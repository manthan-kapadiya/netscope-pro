"""
NetScope Pro - SSDP / UPnP Auto-Discovery Engine
Discovers UPnP-enabled devices, Smart TVs, Android devices, Media Streamers, and Network hardware
broadcasting on 239.255.255.250:1900.
Extracts friendlyName, manufacturer, and modelName automatically with zero credentials.
"""

import socket
import urllib.request
import re
import time
from typing import Dict, Any, Optional


class SSDPResolver:
    """
    Multicast SSDP scanner that extracts hardware identity directly from UPnP device XML.
    """

    _cache: Dict[str, Dict[str, Optional[str]]] = {}
    _last_scan_time: float = 0.0

    @classmethod
    def discover_all(cls, timeout: float = 2.0, force_refresh: bool = False) -> Dict[str, Dict[str, Optional[str]]]:
        """
        Broadcasts M-SEARCH to 239.255.255.250:1900 and parses LOCATION XML responses.
        """
        now = time.time()
        if not force_refresh and (now - cls._last_scan_time) < 60.0 and cls._cache:
            return cls._cache

        devices: Dict[str, Dict[str, Optional[str]]] = {}
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode("utf-8")

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.settimeout(timeout)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            s.sendto(msg, ("239.255.255.250", 1900))
            while True:
                try:
                    data, addr = s.recvfrom(4096)
                    ip = addr[0]
                    if ip in devices:
                        continue
                    text = data.decode("utf-8", errors="ignore")
                    loc_match = re.search(r"LOCATION:\s*(http://[^\r\n]+)", text, re.IGNORECASE)
                    if loc_match:
                        loc_url = loc_match.group(1).strip()
                        try:
                            req = urllib.request.Request(loc_url, headers={"User-Agent": "NetScopePro/2.0"})
                            with urllib.request.urlopen(req, timeout=1.2) as resp:
                                xml_data = resp.read().decode("utf-8", errors="ignore")
                                fn = re.search(r"<friendlyName>([^<]+)</friendlyName>", xml_data)
                                mf = re.search(r"<manufacturer>([^<]+)</manufacturer>", xml_data)
                                md = re.search(r"<modelName>([^<]+)</modelName>", xml_data)
                                dt = re.search(r"<deviceType>([^<]+)</deviceType>", xml_data)
                                devices[ip] = {
                                    "friendly_name": fn.group(1).strip() if fn else None,
                                    "manufacturer": mf.group(1).strip() if mf else None,
                                    "model": md.group(1).strip() if md else None,
                                    "device_type": dt.group(1).strip() if dt else None
                                }
                        except Exception:
                            pass
                except socket.timeout:
                    break
        except Exception:
            pass
        finally:
            s.close()

        cls._cache = devices
        cls._last_scan_time = now
        return devices

    @classmethod
    def get_device_info(cls, ip: str) -> Optional[Dict[str, Optional[str]]]:
        """Returns cached or queried SSDP device information for an IP."""
        if not cls._cache:
            cls.discover_all(timeout=1.5)
        return cls._cache.get(ip)
