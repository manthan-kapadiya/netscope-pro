"""
NetScope Pro - Enterprise DHCP Lease & Hostname Importer
Automatically parses DHCP lease databases and server exports to map
IPs and MACs to their authoritative device hostnames (Option 12) without manual labeling.

Supports:
  1. dnsmasq / OpenWrt / pfSense / FortiGate lease format:
     <timestamp> <mac> <ip> <hostname> <client-id>
  2. JSON lease files (Windows Server DHCP / Router API exports)
  3. CSV lease files
"""

import os
import re
import json
import csv
from typing import Dict, Any, Optional

DEFAULT_SEARCH_PATHS = [
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "dhcp_leases.json"),
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "dhcp_leases.csv"),
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "dhcp_leases.txt"),
    os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "dnsmasq.leases"),
    r"C:\ProgramData\NetScopePro\dhcp_leases.json",
    r"/var/lib/misc/dnsmasq.leases",
    r"/var/dhcpd/var/db/dhcpd.leases"
]


class DhcpLeaseManager:
    """
    Loads and indexes DHCP lease hostnames by IP and normalized MAC.
    """

    _ip_to_host: Dict[str, str] = {}
    _mac_to_host: Dict[str, str] = {}
    _loaded: bool = False

    @classmethod
    def normalize_mac(cls, mac: str) -> str:
        clean = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(clean) == 12:
            return ":".join(clean[i:i+2] for i in range(0, 12, 2))
        return mac.upper()

    @classmethod
    def load_leases(cls, custom_path: Optional[str] = None) -> None:
        cls._ip_to_host.clear()
        cls._mac_to_host.clear()

        paths_to_check = [custom_path] if custom_path else DEFAULT_SEARCH_PATHS

        for path in paths_to_check:
            if not path or not os.path.isfile(path):
                continue
            try:
                cls._parse_file(path)
            except Exception:
                pass

        cls._loaded = True

    @classmethod
    def _parse_file(cls, path: str) -> None:
        ext = os.path.splitext(path)[1].lower()

        if ext == ".json":
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)
                if isinstance(data, list):
                    for item in data:
                        ip = item.get("ip") or item.get("IPAddress")
                        mac = item.get("mac") or item.get("ClientId") or item.get("MACAddress")
                        host = item.get("hostname") or item.get("HostName") or item.get("name")
                        if host and host != "*":
                            if ip: cls._ip_to_host[ip.strip()] = host.strip()
                            if mac: cls._mac_to_host[cls.normalize_mac(mac)] = host.strip()
                elif isinstance(data, dict):
                    for k, v in data.items():
                        if isinstance(v, dict):
                            host = v.get("hostname") or v.get("name")
                            if host:
                                if "." in k: cls._ip_to_host[k.strip()] = host.strip()
                                elif ":" in k or "-" in k: cls._mac_to_host[cls.normalize_mac(k)] = host.strip()

        elif ext == ".csv":
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip = row.get("IPAddress") or row.get("ip") or row.get("IP")
                    mac = row.get("MACAddress") or row.get("mac") or row.get("MAC")
                    host = row.get("HostName") or row.get("hostname") or row.get("Name")
                    if host and host != "*":
                        if ip: cls._ip_to_host[ip.strip()] = host.strip()
                        if mac: cls._mac_to_host[cls.normalize_mac(mac)] = host.strip()

        else:
            # dnsmasq / unix lease format: <timestamp> <mac> <ip> <hostname> <client-id>
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) >= 4:
                        mac, ip, host = parts[1], parts[2], parts[3]
                        if host and host != "*":
                            cls._ip_to_host[ip.strip()] = host.strip()
                            cls._mac_to_host[cls.normalize_mac(mac)] = host.strip()

    @classmethod
    def get_hostname(cls, ip: str, mac: Optional[str] = None) -> Optional[str]:
        if not cls._loaded:
            cls.load_leases()
        if ip in cls._ip_to_host:
            return cls._ip_to_host[ip]
        if mac:
            norm_mac = cls.normalize_mac(mac)
            if norm_mac in cls._mac_to_host:
                return cls._mac_to_host[norm_mac]
        return None
