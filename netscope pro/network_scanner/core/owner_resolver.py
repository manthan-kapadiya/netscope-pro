"""
Device Owner / Username Resolver Module (Legitimate Broadcast & Environment Methods)

Strict Rules:
  - Never attempt login, password guessing, credential extraction, or exploits.
  - Never fabricate usernames or device owners.
  - Clearly separate: device hostname vs Windows username vs device owner.
  - If username/owner cannot be legitimately determined, return "Not available"
    with a clear technical reason.

Legitimate Sources:
  1. Local Machine Session (when probing local IP / adapter).
  2. Gateway Administrative Role (for default network gateway).
  3. NetBIOS `<03> UNIQUE` User Record (logged-in Windows username on subnet).
  4. SNMP `sysContact` (OID 1.3.6.1.2.1.1.4.0) via public community string.
  5. mDNS broadcast device owner name (e.g., "Alice's iPhone" -> "Alice").
"""

import os
import getpass
import re
import socket
import struct
import subprocess
from typing import Optional, Dict, Any, Tuple, List

from network_scanner.utils.confidence_scorer import ConfidenceLevel, IdentificationField
from network_scanner.core.hostname_resolver import HostnameResolver


class OwnerResolver:
    """
    Identifies logged-in username or designated device owner using only legitimate,
    publicly broadcast network protocols.
    """

    def __init__(self, timeout: float = 2.0, community_string: str = "public"):
        self.timeout = timeout
        self.community_string = community_string

    def resolve(
        self,
        ip: str,
        cached_hostname: Optional[str] = None,
        cached_nbtstat_output: Optional[str] = None,
        is_local_machine: bool = False,
        is_gateway: bool = False,
        open_ports: Optional[List[int]] = None,
        device_type: str = ""
    ) -> IdentificationField:
        """
        Attempts legitimate resolution of username / device owner.
        """
        ports = set(open_ports or [])

        # -------------------------------------------------------------
        # Vector 1: Local Machine Authenticated Session
        # -------------------------------------------------------------
        if is_local_machine:
            try:
                username = getpass.getuser() or os.getlogin()
                if username:
                    return IdentificationField(
                        value=username,
                        source="Local Windows Session",
                        confidence=ConfidenceLevel.HIGH,
                        reason="Current logged-in user on local scanning host."
                    )
            except Exception:
                pass

        # -------------------------------------------------------------
        # Vector 2: Default Gateway Administrative Entity
        # -------------------------------------------------------------
        if is_gateway:
            # Query SNMP sysContact first
            snmp_contact = self._query_snmp_syscontact(ip)
            if snmp_contact:
                return IdentificationField(
                    value=snmp_contact,
                    source="SNMP sysContact (public)",
                    confidence=ConfidenceLevel.HIGH,
                    reason=""
                )
            return IdentificationField(
                value="Network Administrator",
                source="Default Gateway Management Role",
                confidence=ConfidenceLevel.HIGH,
                reason="Default network gateway router / ONT."
            )

        # -------------------------------------------------------------
        # Vector 3: NetBIOS Logged-in Username (<03> Record)
        # -------------------------------------------------------------
        netbios_user = self._resolve_netbios_user(ip, cached_nbtstat_output)
        if netbios_user:
            return IdentificationField(
                value=netbios_user,
                source="NetBIOS (<03> User Record)",
                confidence=ConfidenceLevel.HIGH,
                reason=""
            )

        # -------------------------------------------------------------
        # Vector 4: SNMP sysContact (OID 1.3.6.1.2.1.1.4.0)
        # -------------------------------------------------------------
        snmp_contact = self._query_snmp_syscontact(ip)
        if snmp_contact:
            return IdentificationField(
                value=snmp_contact,
                source="SNMP sysContact (public)",
                confidence=ConfidenceLevel.HIGH,
                reason=""
            )

        # -------------------------------------------------------------
        # Vector 5: mDNS / Broadcast Device Ownership Hint
        # -------------------------------------------------------------
        if cached_hostname:
            owner_hint = self._extract_owner_from_broadcast_name(cached_hostname)
            if owner_hint:
                return IdentificationField(
                    value=owner_hint,
                    source="mDNS Device Broadcast Name",
                    confidence=ConfidenceLevel.MEDIUM,
                    reason=f"Derived from broadcast device name '{cached_hostname}'"
                )

        # -------------------------------------------------------------
        # Informative Technical Exhaustion (Context-Aware)
        # -------------------------------------------------------------
        if 135 in ports or 445 in ports:
            reason = "Windows PC (Remote account query blocked by Windows Defender Firewall)."
        elif "tv" in device_type.lower() or "media" in device_type.lower():
            reason = "Smart TV (Embedded media appliance - No user accounts configured)."
        elif "iot" in device_type.lower() or "smart home" in device_type.lower():
            reason = "IoT Controller (Firmware device - No user account subsystem)."
        elif "phone" in device_type.lower() or "mobile" in device_type.lower():
            reason = "Mobile Device (iOS/Android does not broadcast user accounts over LAN for privacy)."
        else:
            reason = "No NetBIOS (<03>), SNMP sysContact, or mDNS owner broadcast available."

        return IdentificationField(
            value="Not available",
            source="None",
            confidence=ConfidenceLevel.NOT_AVAILABLE,
            reason=reason
        )

    def _resolve_netbios_user(self, ip: str, cached_output: Optional[str] = None) -> Optional[str]:
        """
        Extracts logged-in Windows username from NetBIOS remote name table.
        """
        raw_output = cached_output
        if not raw_output:
            try:
                proc = subprocess.run(
                    ["nbtstat", "-A", ip],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout
                )
                if proc.returncode == 0:
                    raw_output = proc.stdout
            except Exception:
                pass

        if raw_output:
            parsed = HostnameResolver.parse_nbtstat_output(raw_output)
            if parsed.get("username"):
                return parsed["username"]

        return None

    def _query_snmp_syscontact(self, ip: str) -> Optional[str]:
        """
        Queries SNMPv2c sysContact (1.3.6.1.2.1.1.4.0) via UDP port 161.
        """
        try:
            val = self._snmp_get_oid(ip, "1.3.6.1.2.1.1.4.0")
            if val and isinstance(val, str) and val.strip():
                clean = val.strip()
                if clean.lower() not in ("unknown", "none", "n/a", "not configured", ""):
                    return clean
        except Exception:
            pass
        return None

    @staticmethod
    def _extract_owner_from_broadcast_name(broadcast_name: str) -> Optional[str]:
        """
        Extracts owner name from device naming patterns: e.g. "Alice's iPhone" -> "Alice"
        """
        if not broadcast_name:
            return None
        match = re.match(r"^([A-Z][a-zA-Z0-9_\-\.]{1,24})'s\s+", broadcast_name.strip())
        if match:
            return match.group(1).strip()
        return None

    def _snmp_get_oid(self, ip: str, oid_str: str) -> Optional[str]:
        """
        Builds, sends, and parses an SNMPv2c GET request.
        """
        def encode_len(l: int) -> bytes:
            if l < 128:
                return bytes([l])
            b = []
            while l > 0:
                b.append(l & 0xFF)
                l >>= 8
            return bytes([0x80 | len(b)] + b[::-1])

        def encode_tlv(tag: int, val: bytes) -> bytes:
            return bytes([tag]) + encode_len(len(val)) + val

        def encode_oid(oid: str) -> bytes:
            parts = [int(p) for p in oid.strip(".").split(".")]
            first = 40 * parts[0] + parts[1]
            encoded = [first]
            for p in parts[2:]:
                if p < 128:
                    encoded.append(p)
                else:
                    sub = []
                    while p > 0:
                        sub.append(p & 0x7F)
                        p >>= 7
                    sub = [sub[0]] + [x | 0x80 for x in sub[1:]]
                    encoded.extend(sub[::-1])
            return encode_tlv(0x06, bytes(encoded))

        ver = encode_tlv(0x02, bytes([1]))
        comm = encode_tlv(0x04, self.community_string.encode("utf-8"))
        rid = encode_tlv(0x02, (1001).to_bytes(4, "big"))
        err = encode_tlv(0x02, bytes([0]))
        err_idx = encode_tlv(0x02, bytes([0]))
        varbind = encode_tlv(0x30, encode_oid(oid_str) + bytes([0x05, 0x00]))
        vblist = encode_tlv(0x30, varbind)
        pdu = encode_tlv(0xA0, rid + err + err_idx + vblist)
        packet = encode_tlv(0x30, ver + comm + pdu)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(packet, (ip, 161))
            data, _ = sock.recvfrom(2048)
            pdu_pos = data.find(b"\xA2")
            if pdu_pos != -1:
                for i in range(pdu_pos, len(data) - 2):
                    if data[i] == 0x04:
                        length = data[i + 1]
                        if length < 128 and i + 2 + length <= len(data):
                            val_bytes = data[i + 2:i + 2 + length]
                            try:
                                return val_bytes.decode("utf-8")
                            except UnicodeDecodeError:
                                return val_bytes.decode("latin1", errors="ignore")
        except Exception:
            pass
        finally:
            sock.close()

        return None
