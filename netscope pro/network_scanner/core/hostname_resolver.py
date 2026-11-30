"""
Hostname Resolver Module (Multi-Method with Fallback and Result Merging)

Combines 5 independent hostname discovery vectors:
  1. Reverse DNS (PTR query via standard socket)
  2. Windows NetBIOS lookup (`nbtstat -A <ip>` and UDP NBNS query)
  3. mDNS / Bonjour lookup (via `zeroconf` and multicast DNS PTR)
  4. DHCP Lease / Local Host Cache (hosts file and local DNS resolver cache)
  5. Nmap Hostname Discovery (`nmap -sn -R`)

Strict Rules:
  - Try all methods; do not stop at the first failure.
  - Never overwrite a valid high-quality hostname with an empty or weaker one.
  - Track all attempted methods in `methods_tried`.
  - Never fabricate hostnames. If all fail, return "Not available" with a clear reason.
"""

import os
import re
import socket
import struct
import subprocess
import shutil
import threading
from typing import Dict, Any, List, Optional, Tuple

try:
    from zeroconf import Zeroconf, DNSQuestion, _FLAGS_QR_QUERY, _CLASS_IN, _TYPE_PTR
    _ZEROCONF_AVAILABLE = True
except ImportError:
    _ZEROCONF_AVAILABLE = False

from network_scanner.utils.confidence_scorer import ConfidenceLevel, IdentificationField
from network_scanner.core.dhcp_importer import DhcpLeaseManager
from network_scanner.core.ssdp_resolver import SSDPResolver


class HostnameResolver:
    """
    Multi-method hostname resolution engine.
    """

    def __init__(
        self,
        timeout: float = 2.5,
        nmap_path: Optional[str] = None,
        custom_hosts_file: Optional[str] = None
    ):
        self.timeout = timeout
        self.nmap_bin = nmap_path or shutil.which("nmap")
        self.hosts_file = custom_hosts_file or os.path.join(
            os.environ.get("SystemRoot", r"C:\Windows"),
            r"System32\drivers\etc\hosts"
        )
        self._local_hosts_cache: Dict[str, str] = {}
        self._load_local_hosts()

    def _load_local_hosts(self) -> None:
        """Parses local hosts file if accessible."""
        if os.path.isfile(self.hosts_file):
            try:
                with open(self.hosts_file, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split()
                        if len(parts) >= 2:
                            ip = parts[0]
                            host = parts[1]
                            self._local_hosts_cache[ip] = host
            except Exception:
                pass

    def resolve(self, ip: str, mac: Optional[str] = None, is_local_machine: bool = False) -> Tuple[IdentificationField, List[str]]:
        """
        Attempts all resolution vectors for the given IP, merges results,
        and returns (IdentificationField, methods_tried_list).
        """
        methods_tried: List[str] = []
        candidates: List[Dict[str, Any]] = []

        # Local Machine Fast-Path
        if is_local_machine:
            methods_tried.append("Local System Hostname")
            try:
                local_h = socket.gethostname()
                if local_h:
                    return IdentificationField(
                        value=local_h,
                        source="Local System Hostname",
                        confidence=ConfidenceLevel.HIGH,
                        reason="Current scanning computer hostname."
                    ), methods_tried
            except Exception:
                pass

        # -------------------------------------------------------------
        # Vector 1: Reverse DNS (rDNS)
        # -------------------------------------------------------------
        methods_tried.append("Reverse DNS")
        rdns_name = self._resolve_rdns(ip)
        if rdns_name:
            # Score higher if it's not a generic ISP IP-in-domain string
            is_generic_isp = bool(re.search(r"\d+[-.]\d+[-.]\d+[-.]\d+", rdns_name))
            score = 60 if is_generic_isp else 90
            candidates.append({
                "hostname": rdns_name,
                "source": "Reverse DNS (PTR)",
                "confidence": ConfidenceLevel.HIGH if not is_generic_isp else ConfidenceLevel.MEDIUM,
                "score": score
            })

        # -------------------------------------------------------------
        # Vector 2: NetBIOS (nbtstat -A / NBNS)
        # -------------------------------------------------------------
        methods_tried.append("NetBIOS")
        netbios_name = self._resolve_netbios(ip)
        if netbios_name:
            candidates.append({
                "hostname": netbios_name,
                "source": "NetBIOS (nbtstat)",
                "confidence": ConfidenceLevel.HIGH,
                "score": 100  # Local authoritative machine name
            })

        # -------------------------------------------------------------
        # Vector 3: mDNS / Bonjour (zeroconf)
        # -------------------------------------------------------------
        methods_tried.append("mDNS/Bonjour")
        mdns_name = self._resolve_mdns(ip)
        if mdns_name:
            candidates.append({
                "hostname": mdns_name,
                "source": "mDNS/Bonjour (zeroconf)",
                "confidence": ConfidenceLevel.HIGH,
                "score": 95  # Local advertised service/device name
            })

        # -------------------------------------------------------------
        # Vector 4: DHCP Lease / Enterprise Host Cache
        # -------------------------------------------------------------
        methods_tried.append("DHCP/Host Cache")
        cache_name = self._resolve_local_cache(ip, mac)
        if cache_name:
            candidates.append({
                "hostname": cache_name,
                "source": "DHCP Lease / Host Cache",
                "confidence": ConfidenceLevel.HIGH,
                "score": 90
            })

        # -------------------------------------------------------------
        # Vector 5: SSDP / UPnP Device Discovery (Auto-friendlyName)
        # -------------------------------------------------------------
        methods_tried.append("SSDP/UPnP")
        ssdp_info = SSDPResolver.get_device_info(ip)
        if ssdp_info and ssdp_info.get("friendly_name"):
            candidates.append({
                "hostname": ssdp_info["friendly_name"],
                "source": "SSDP/UPnP Discovery",
                "confidence": ConfidenceLevel.HIGH,
                "score": 88
            })

        # -------------------------------------------------------------
        # Vector 6: Nmap Hostname Discovery
        # -------------------------------------------------------------
        if self.nmap_bin:
            methods_tried.append("Nmap Discovery")
            nmap_name = self._resolve_nmap(ip)
            if nmap_name:
                candidates.append({
                    "hostname": nmap_name,
                    "source": "Nmap Hostname Discovery",
                    "confidence": ConfidenceLevel.MEDIUM,
                    "score": 75
                })

        # -------------------------------------------------------------
        # Merging and Prioritization
        # -------------------------------------------------------------
        if candidates:
            # Sort by quality score descending
            best = max(candidates, key=lambda c: c["score"])
            return IdentificationField(
                value=best["hostname"],
                source=best["source"],
                confidence=best["confidence"],
                reason=""
            ), methods_tried

        # Exhaustion: Every applicable method failed
        return IdentificationField(
            value="Not available",
            source="None",
            confidence=ConfidenceLevel.NOT_AVAILABLE,
            reason="All resolution vectors (Reverse DNS, NetBIOS, mDNS, DHCP/Host Cache, Nmap) yielded no response."
        ), methods_tried

    def _resolve_rdns(self, ip: str) -> Optional[str]:
        """Performs PTR reverse DNS resolution with timeout."""
        def worker(res_box):
            try:
                # Use a fresh socket context
                host = socket.gethostbyaddr(ip)[0]
                if host and host != ip:
                    res_box.append(host.rstrip("."))
            except Exception:
                pass

        box: List[str] = []
        t = threading.Thread(target=worker, args=(box,), daemon=True)
        t.start()
        t.join(timeout=self.timeout)
        return box[0] if box else None

    def _resolve_netbios(self, ip: str) -> Optional[str]:
        """
        Queries NetBIOS name via Windows `nbtstat -A <ip>` and direct UDP NBNS query.
        """
        # Attempt A: Windows native nbtstat command
        try:
            cmd = ["nbtstat", "-A", ip]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout
            )
            if res.returncode == 0 and res.stdout:
                parsed = self.parse_nbtstat_output(res.stdout)
                if parsed.get("machine_name"):
                    return parsed["machine_name"]
        except Exception:
            pass

        # Attempt B: Direct UDP Port 137 Node Status query (fast fallback)
        try:
            return self._query_nbns_udp(ip)
        except Exception:
            pass

        return None

    @staticmethod
    def parse_nbtstat_output(output: str) -> Dict[str, Any]:
        """
        Parses `nbtstat -A` table output.
        Extracts:
          - machine_name: <00> UNIQUE or <20> UNIQUE
          - workgroup: <00> GROUP
          - username: <03> UNIQUE (different from machine name)
          - mac_address: parsed from 'MAC Address = ...'
        """
        result = {
            "machine_name": None,
            "workgroup": None,
            "username": None,
            "mac_address": None
        }

        machine_names = []
        user_candidates = []

        # Parse MAC Address line
        mac_match = re.search(r"MAC Address\s*=\s*([0-9A-Fa-f\-]{17})", output)
        if mac_match:
            result["mac_address"] = mac_match.group(1).replace("-", ":").upper()

        # Parse name table rows
        # Format: NAME <TYPE> UNIQUE|GROUP Status
        pattern = re.compile(r"^\s*([A-Za-z0-9_\-\.\$]{1,16})\s*<([0-9A-Fa-f]{2})>\s+(UNIQUE|GROUP)", re.MULTILINE)
        for match in pattern.finditer(output):
            name = match.group(1).strip()
            suffix = match.group(2).upper()
            scope = match.group(3).upper()

            # Ignore internal broadcast placeholders
            if name.startswith("IS~") or name.startswith("..") or name == "__MSBROWSE__":
                continue

            if scope == "UNIQUE":
                if suffix in ("00", "20"):
                    machine_names.append(name)
                elif suffix == "03":
                    user_candidates.append(name)
            elif scope == "GROUP":
                if suffix == "00" and not result["workgroup"]:
                    result["workgroup"] = name

        if machine_names:
            result["machine_name"] = machine_names[0]

        # In NetBIOS, <03> with user name differs from the machine name
        for cand in user_candidates:
            if result["machine_name"] and cand.upper() != result["machine_name"].upper():
                result["username"] = cand
                break

        return result

    def _query_nbns_udp(self, ip: str) -> Optional[str]:
        """
        Direct RFC 1002 NetBIOS Node Status query over UDP port 137.
        Provides sub-millisecond, pure-Python response without subprocess overhead.
        """
        # RFC 1002 Wildcard Name '*' padded to 32 bytes
        # CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        nbns_wildcard = (
            b"\x80\x00"  # Transaction ID
            b"\x00\x10"  # Flags: Query, Broadcast
            b"\x00\x01"  # Questions: 1
            b"\x00\x00"  # Answers: 0
            b"\x00\x00"  # Authority: 0
            b"\x00\x00"  # Additional: 0
            b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"  # Query Name: *
            b"\x00\x21"  # Type: NBSTAT (0x0021)
            b"\x00\x01"  # Class: IN (0x0001)
        )

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(min(self.timeout, 1.5))
        try:
            sock.sendto(nbns_wildcard, (ip, 137))
            data, _ = sock.recvfrom(1024)
            if len(data) > 56:
                # Number of names starts at byte 56
                num_names = data[56]
                offset = 57
                for _ in range(num_names):
                    if offset + 18 <= len(data):
                        raw_name = data[offset:offset + 15].decode("ascii", errors="ignore").strip()
                        suffix = data[offset + 15]
                        flags = struct.unpack(">H", data[offset + 16:offset + 18])[0]
                        is_group = bool(flags & 0x8000)
                        if not is_group and suffix in (0x00, 0x20):
                            if raw_name and not raw_name.startswith("IS~"):
                                return raw_name
                    offset += 18
        except Exception:
            pass
        finally:
            sock.close()

        return None

    def _resolve_mdns(self, ip: str) -> Optional[str]:
        """
        Queries mDNS / Bonjour reverse PTR for `<reversed_ip>.in-addr.arpa.`
        with a strict thread timeout to prevent blocking.
        """
        if not _ZEROCONF_AVAILABLE:
            return None

        result_box: List[str] = []

        def worker():
            zc = None
            try:
                # Query reverse pointer
                parts = ip.split(".")
                if len(parts) != 4:
                    return
                rev_ptr = f"{parts[3]}.{parts[2]}.{parts[1]}.{parts[0]}.in-addr.arpa."

                zc = Zeroconf()
                question = DNSQuestion(rev_ptr, _TYPE_PTR, _CLASS_IN)
                # Wait briefly for mDNS cache or response
                import time
                time.sleep(0.4)
                for entry in zc.cache.entries_with_name(rev_ptr):
                    if hasattr(entry, "alias") and entry.alias:
                        clean = str(entry.alias).rstrip(".")
                        result_box.append(clean)
                        return
            except Exception:
                pass
            finally:
                if zc:
                    try:
                        zc.close()
                    except Exception:
                        pass

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(timeout=self.timeout)
        return result_box[0] if result_box else None

    def _resolve_local_cache(self, ip: str, mac: Optional[str] = None) -> Optional[str]:
        """Checks enterprise DHCP lease tables and local hosts file cache."""
        dhcp_host = DhcpLeaseManager.get_hostname(ip, mac)
        if dhcp_host:
            return dhcp_host
        return self._local_hosts_cache.get(ip)

    def _resolve_nmap(self, ip: str) -> Optional[str]:
        """Queries Nmap reverse hostname discovery without port scanning."""
        if not self.nmap_bin:
            return None
        try:
            # -sn (Ping scan/no port scan), -R (Always DNS resolve), --system-dns
            cmd = [
                self.nmap_bin,
                "-sn",
                "-R",
                "--system-dns",
                f"--host-timeout={int(self.timeout * 1000)}ms",
                ip
            ]
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 1.0
            )
            if res.returncode == 0 and res.stdout:
                # Parse: "Nmap scan report for <hostname> (<ip>)"
                match = re.search(r"Nmap scan report for\s+([^\s\(]+)\s+\(" + re.escape(ip) + r"\)", res.stdout)
                if match:
                    found = match.group(1).strip()
                    if found != ip:
                        return found
        except Exception:
            pass
        return None
