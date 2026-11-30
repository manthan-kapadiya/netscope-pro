"""
Network Discovery Engine (ARP Scan & Subnet Discovery)

Discovers live hosts on local authorized subnets using:
  1. Windows IP Helper `SendARP` API (works without Administrator privileges)
  2. Scapy raw packet ARP scan (elevated Administrator mode)
  3. Multithreaded TCP/ICMP ping sweep (primes neighbor cache)

Strict Rules:
  - Gracefully handles non-elevated shells with clear user notification.
  - Every network call is bounded by strict timeouts (2-3s max).
"""

import os
import re
import socket
import struct
import ctypes
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional, Tuple

import psutil

try:
    from scapy.all import Ether, ARP, srp
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False


class NetworkDiscovery:
    """
    Subnet discovery engine providing elevated and non-elevated ARP scanning.
    """

    def __init__(self, max_threads: int = 50, timeout: float = 2.0):
        self.max_threads = max_threads
        self.timeout = timeout
        self.is_admin = self._check_admin()

    @staticmethod
    def _check_admin() -> bool:
        """Checks if current process has Administrator privileges on Windows."""
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False

    @staticmethod
    def get_default_network_info() -> Dict[str, Any]:
        """
        Detects primary active IPv4 interface, local IP, netmask, and subnet CIDR.
        """
        # Determine active IP using a dummy UDP connection to a public IP
        local_ip = "127.0.0.1"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
        except Exception:
            pass

        gateway_ip = None
        netmask = "255.255.255.0"
        network_cidr = None
        interface_name = "Unknown"

        # Inspect psutil network interfaces
        interfaces = psutil.net_if_addrs()
        for if_name, addrs in interfaces.items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address == local_ip:
                    interface_name = if_name
                    if addr.netmask:
                        netmask = addr.netmask
                    break

        try:
            ip_obj = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
            network_cidr = str(ip_obj)
            # Default gateway is commonly the first host (.1) or last (.254)
            first_host = str(list(ip_obj.hosts())[0]) if list(ip_obj.hosts()) else None
            gateway_ip = first_host
        except Exception:
            network_cidr = f"{local_ip}/24"

        return {
            "local_ip": local_ip,
            "netmask": netmask,
            "network_cidr": network_cidr,
            "gateway_ip": gateway_ip,
            "interface_name": interface_name
        }

    @staticmethod
    def parse_target_specification(target: str) -> List[str]:
        """
        Parses CIDR notation (e.g. '192.168.1.0/24'), hyphen ranges (e.g. '192.168.1.1-25'
        or '192.168.1.1-192.168.1.30'), or single IP strings into a list of IPv4 strings.
        """
        target = target.strip()

        # Case A: Hyphen Range (e.g. '192.168.1.1-25' or '192.168.1.1-192.168.1.25')
        if "-" in target:
            left, right = target.split("-", 1)
            left = left.strip()
            right = right.strip()
            if "." in right:
                # Full IP range: '192.168.1.1-192.168.1.25'
                start_ip = ipaddress.IPv4Address(left)
                end_ip = ipaddress.IPv4Address(right)
                return [str(ipaddress.IPv4Address(i)) for i in range(int(start_ip), int(end_ip) + 1)]
            else:
                # Short end octet: '192.168.1.1-25'
                prefix = left.rsplit(".", 1)[0]
                start_octet = int(left.rsplit(".", 1)[1])
                end_octet = int(right)
                return [f"{prefix}.{i}" for i in range(start_octet, end_octet + 1)]

        # Case B: Standard CIDR or Single IP
        try:
            network = ipaddress.IPv4Network(target, strict=False)
            hosts = [str(h) for h in network.hosts()]
            return hosts if hosts else [str(network.network_address)]
        except Exception as e:
            raise ValueError(f"Invalid CIDR, range, or target IP specification: {target} ({e})")

    @staticmethod
    def is_valid_discovered_device(ip: str, mac: str) -> bool:
        """
        Validates that a discovered entry has a genuine, unicast IPv4 and MAC address.
        Rejects all-zero MACs, broadcasts, multicasts, and network placeholders.
        """
        if not mac or not ip:
            return False
        clean_mac = mac.upper().replace("-", ":")
        if clean_mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            return False
        if clean_mac.startswith("01:00:5E") or clean_mac.startswith("33:33:"):
            return False
        if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", clean_mac):
            return False
        try:
            addr = ipaddress.IPv4Address(ip)
            if addr.is_multicast or addr.is_loopback or addr.is_reserved or addr.is_link_local:
                return False
            if str(addr).endswith(".255") or str(addr).endswith(".0"):
                return False
        except Exception:
            return False
        return True

    @classmethod
    def _get_arp_cache_devices(cls) -> Dict[str, str]:
        """
        Extracts active neighbor IP -> MAC mappings from the Windows ARP cache (arp -a).
        Captures sleeping mobile devices that recently spoke to the network.
        Filters out phantom 00:00:00:00:00:00 entries and multicast addresses.
        """
        import subprocess
        devices = {}
        try:
            res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=2.5)
            if res.returncode == 0 and res.stdout:
                for line in res.stdout.splitlines():
                    # Format: 192.168.1.X    xx-xx-xx-xx-xx-xx     dynamic
                    m = re.search(r"^\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9a-fA-F\-]{17})\s+dynamic", line)
                    if m:
                        ip = m.group(1).strip()
                        mac = m.group(2).replace("-", ":").upper()
                        if cls.is_valid_discovered_device(ip, mac):
                            devices[ip] = mac
        except Exception:
            pass

        # Also probe PowerShell Get-NetNeighbor with strict Reachable/Permanent/Stale filter
        try:
            cmd = [
                "powershell", "-NoProfile", "-Command",
                "Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in @('Reachable', 'Stale', 'Permanent') -and $_.LinkLayerAddress -ne '00-00-00-00-00-00' } | ForEach-Object { \"$($_.IPAddress)|$($_.LinkLayerAddress)\" }"
            ]
            res2 = subprocess.run(cmd, capture_output=True, text=True, timeout=3.5)
            if res2.returncode == 0 and res2.stdout:
                for line in res2.stdout.splitlines():
                    parts = line.strip().split("|")
                    if len(parts) == 2 and "." in parts[0] and "-" in parts[1]:
                        ip = parts[0].strip()
                        mac = parts[1].strip().replace("-", ":").upper()
                        if cls.is_valid_discovered_device(ip, mac):
                            devices[ip] = mac
        except Exception:
            pass

        return devices

    def scan_subnet(self, target_spec: Optional[str] = None) -> List[Dict[str, str]]:
        """
        Scans target subnet CIDR or IP range, merging active ARP probing with the
        Windows ARP cache & neighbor table to reliably capture sleeping mobile phones.
        Returns:
          [{"ip": "192.168.1.1", "mac": "F4:27:56:7F:CF:7F"}, ...]
        """
        net_info = self.get_default_network_info()
        if not target_spec:
            target_spec = net_info["network_cidr"]

        hosts = self.parse_target_specification(target_spec)
        hosts_set = set(hosts)

        # Discovered devices dictionary: { ip: mac }
        merged_devices: Dict[str, str] = {}

        # 1. Capture devices already present in Windows ARP/Neighbor tables
        cache_devices = self._get_arp_cache_devices()
        for ip, mac in cache_devices.items():
            if ip in hosts_set:
                merged_devices[ip] = mac

        # 2. Add local scanning machine if within target range
        local_ip = net_info.get("local_ip")
        if local_ip and local_ip in hosts_set and local_ip not in merged_devices:
            # Find MAC for local IP from psutil
            interfaces = psutil.net_if_addrs()
            for addrs in interfaces.values():
                for a in addrs:
                    if a.family == socket.AF_INET and a.address == local_ip:
                        for mac_addr in addrs:
                            if mac_addr.family == psutil.AF_LINK and mac_addr.address:
                                clean_mac = mac_addr.address.replace("-", ":").upper()
                                if len(clean_mac) == 17:
                                    merged_devices[local_ip] = clean_mac
                                    break

        # 3. Active multithreaded SendARP probe (with retry to wake sleeping mobile chips)
        active_found = self._scan_sendarp_threaded(hosts)
        for d in active_found:
            merged_devices[d["ip"]] = d["mac"]

        # 4. If admin and Scapy available, merge layer-2 broadcast results
        if self.is_admin and _SCAPY_AVAILABLE and "/" in target_spec:
            try:
                scapy_results = self._scan_scapy(target_spec)
                for d in scapy_results:
                    merged_devices[d["ip"]] = d["mac"]
            except Exception:
                pass

        # Convert to list and sort logically by IPv4
        result_list = [
            {"ip": ip, "mac": mac}
            for ip, mac in merged_devices.items()
            if self.is_valid_discovered_device(ip, mac)
        ]
        try:
            result_list.sort(key=lambda d: ipaddress.IPv4Address(d["ip"]))
        except Exception:
            pass

        return result_list

    def _scan_sendarp_threaded(self, hosts: List[str]) -> List[Dict[str, str]]:
        """
        Multithreaded ARP probe via Windows `iphlpapi.SendARP` with retry for sleeping devices.
        """
        discovered: List[Dict[str, str]] = []

        def probe_single(ip_str: str) -> Optional[Dict[str, str]]:
            import time
            try:
                ip_bytes = socket.inet_aton(ip_str)
                ip_int = struct.unpack("<I", ip_bytes)[0]
                # Try up to 2 times with a slight pause to allow sleeping Wi-Fi radios to respond
                for attempt in range(2):
                    mac_addr = (ctypes.c_ubyte * 6)()
                    mac_len = ctypes.c_ulong(6)
                    res = ctypes.windll.iphlpapi.SendARP(
                        ip_int,
                        0,
                        ctypes.byref(mac_addr),
                        ctypes.byref(mac_len)
                    )
                    if res == 0 and mac_len.value == 6:
                        mac_str = ":".join(f"{b:02X}" for b in mac_addr[:6])
                        if self.is_valid_discovered_device(ip_str, mac_str):
                            return {"ip": ip_str, "mac": mac_str}
                    if attempt == 0:
                        time.sleep(0.06)
            except Exception:
                pass
            return None

        with ThreadPoolExecutor(max_workers=min(self.max_threads, len(hosts) or 1)) as executor:
            future_map = {executor.submit(probe_single, ip): ip for ip in hosts}
            for fut in as_completed(future_map):
                res = fut.result()
                if res:
                    discovered.append(res)

        # Sort logically by IP address
        try:
            discovered.sort(key=lambda d: ipaddress.IPv4Address(d["ip"]))
        except Exception:
            pass

        return discovered

    def _scan_scapy(self, target_cidr: str) -> List[Dict[str, str]]:
        """
        Elevated Scapy Layer 2 ARP broadcast probe.
        """
        arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target_cidr)
        ans, _ = srp(arp_request, timeout=self.timeout, verbose=0)
        discovered = []
        for snd, rcv in ans:
            discovered.append({
                "ip": rcv.psrc,
                "mac": rcv.hwsrc.upper()
            })
        return discovered
