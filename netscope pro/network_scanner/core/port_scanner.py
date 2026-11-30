"""
Port Scanner & Service Probing Module

Performs ultra-fast, concurrent TCP service probing across standard well-known LAN ports.
Extracts open port numbers, protocol service names, and HTTP banners.
"""

import socket
import ssl
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Tuple, Optional, Any

# Map of high-value service ports on local networks
PORT_MAP = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    135: "MSRPC",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    515: "LPD",
    554: "RTSP",
    631: "IPP",
    1883: "MQTT",
    3389: "RDP",
    5000: "UPnP",
    5357: "WSDAPI",
    7000: "AirPlay",
    8000: "HTTP-Alt",
    8008: "Cast",
    8009: "Cast",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8554: "RTSP-Alt",
    9100: "Printer"
}


class PortScanner:
    """
    Multithreaded lightweight service port scanner.
    """

    def __init__(self, timeout: float = 0.25):
        self.timeout = timeout

    def scan_ports(self, ip: str) -> Tuple[List[int], List[str], str]:
        """
        Scans target IP across standard LAN service ports.
        Returns:
          (open_ports_list, service_names_list, http_banner_string)
        """
        open_ports: List[int] = []

        def probe_single_port(port: int) -> Optional[int]:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            try:
                if s.connect_ex((ip, port)) == 0:
                    return port
            except Exception:
                pass
            finally:
                s.close()
            return None

        # Probe all candidate ports concurrently
        with ThreadPoolExecutor(max_workers=min(25, len(PORT_MAP))) as executor:
            results = executor.map(probe_single_port, PORT_MAP.keys())
            open_ports = sorted([p for p in results if p is not None])

        services = [PORT_MAP[p] for p in open_ports]

        # Extract HTTP Banner / Title if web services are detected
        banner = self._grab_banner(ip, open_ports)

        return open_ports, services, banner

    def _grab_banner(self, ip: str, open_ports: List[int]) -> str:
        """
        Retrieves HTTP Server header and <title> tag if port 80/8080/443 is open.
        """
        banner_parts = []
        ctx = ssl._create_unverified_context()

        for port in [80, 8080, 8008, 443]:
            if port in open_ports:
                proto = "https" if port in (443, 8443) else "http"
                url = f"{proto}://{ip}:{port}/"
                try:
                    req = urllib.request.Request(
                        url,
                        headers={"User-Agent": "NetScopePro/2.0"}
                    )
                    with urllib.request.urlopen(req, timeout=1.0, context=ctx) as resp:
                        server = resp.headers.get("Server", "").strip()
                        if server:
                            banner_parts.append(f"Server: {server}")
                        content = resp.read(2048).decode("utf-8", errors="ignore")
                        match = re.search(r"<title>([^<]{1,60})</title>", content, re.IGNORECASE)
                        if match:
                            title = match.group(1).strip()
                            if title:
                                banner_parts.append(f"Title: {title}")
                        break
                except Exception:
                    pass

        return " | ".join(banner_parts)
