"""
NetScope Pro - Accurate Network Device Identification System
Main Entry Point & Orchestration Module
"""

import sys
import os
import json
import argparse
import time
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress

# Ensure package is on sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from network_scanner.core.discovery import NetworkDiscovery
from network_scanner.core.port_scanner import PortScanner
from network_scanner.core.vendor_lookup import VendorLookup
from network_scanner.core.hostname_resolver import HostnameResolver
from network_scanner.core.owner_resolver import OwnerResolver
from network_scanner.core.device_classifier import DeviceClassifier
from network_scanner.core.label_manager import LabelManager
from network_scanner.utils.confidence_scorer import ConfidenceLevel


class NetworkScannerApp:
    """
    Coordinates device discovery and accurate identification across all protocol vectors.
    """

    def __init__(
        self,
        oui_file: Optional[str] = None,
        enable_online_fallback: bool = True,
        timeout: float = 2.5,
        threads: int = 50
    ):
        self.timeout = timeout
        self.discovery = NetworkDiscovery(max_threads=threads, timeout=timeout)
        self.port_scanner = PortScanner(timeout=0.25)
        self.vendor_lookup = VendorLookup(
            oui_file_path=oui_file,
            enable_online_fallback=enable_online_fallback,
            timeout=timeout
        )
        self.hostname_resolver = HostnameResolver(timeout=timeout)
        self.owner_resolver = OwnerResolver(timeout=timeout)

    def scan_and_identify(self, target_cidr: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Discovers active devices and performs deep identification and service probing concurrently.
        """
        net_info = self.discovery.get_default_network_info()
        cidr = target_cidr or net_info["network_cidr"]
        gateway_ip = net_info.get("gateway_ip")
        local_ip = net_info.get("local_ip")

        # Discover live hosts via ARP scan / SendARP
        raw_devices = self.discovery.scan_subnet(cidr)

        def identify_single_device(dev: Dict[str, str]) -> Dict[str, Any]:
            ip = dev["ip"]
            mac = dev["mac"]
            is_gw = (ip == gateway_ip)
            is_local = (ip == local_ip)

            # 1. Probe Common Service Ports (HTTP, SMB, DNS, Cast, etc.)
            open_ports, services, banner = self.port_scanner.scan_ports(ip)

            # 2. Hostname Identification (rDNS, NetBIOS, mDNS, DHCP/Host cache, SSDP, Nmap)
            hostname_field, methods_tried = self.hostname_resolver.resolve(
                ip=ip,
                mac=mac,
                is_local_machine=is_local
            )

            # 3. Vendor Identification (MAC -> Manufacturer + SSDP/Secondary Fingerprinting)
            vendor_field = self.vendor_lookup.lookup(
                raw_mac=mac,
                open_ports=open_ports,
                banner=banner,
                hostname=hostname_field.value,
                is_local_machine=is_local,
                ip=ip
            )

            is_rand = VendorLookup.is_randomized_mac(mac)

            # 4. Device Classification (Role, Hardware Type, & OS)
            device_type = DeviceClassifier.classify(
                ip=ip,
                vendor=vendor_field.value,
                hostname=hostname_field.value,
                open_ports=open_ports,
                services=services,
                banner=banner,
                is_gateway=is_gw,
                is_local_machine=is_local,
                is_randomized=is_rand
            )

            # 5. Owner / Username Identification (Local session, Gateway role, NetBIOS <03>, SNMP)
            owner_field = self.owner_resolver.resolve(
                ip=ip,
                cached_hostname=hostname_field.value if hostname_field.value != "Not available" else None,
                is_local_machine=is_local,
                is_gateway=is_gw,
                open_ports=open_ports,
                device_type=device_type
            )

            # 6. Apply Persistent Custom User Labels (if defined by user)
            custom_label = LabelManager.get_label(mac)
            final_vendor = vendor_field.value
            final_hostname = hostname_field.value
            final_type = device_type
            final_owner = owner_field.value
            vendor_src = vendor_field.source
            owner_src = owner_field.source

            if custom_label:
                if custom_label.get("vendor"):
                    final_vendor = custom_label["vendor"]
                    vendor_src = "Custom User Label"
                if custom_label.get("name"):
                    final_hostname = custom_label["name"]
                if custom_label.get("device_type"):
                    final_type = custom_label["device_type"]
                if custom_label.get("owner"):
                    final_owner = custom_label["owner"]
                    owner_src = "Custom User Label"

            return {
                "ip": ip,
                "mac": mac,
                "vendor": final_vendor,
                "vendor_confidence": vendor_field.confidence,
                "vendor_source": vendor_src,
                "vendor_reason": vendor_field.reason,
                "hostname": final_hostname,
                "hostname_source": hostname_field.source,
                "hostname_confidence": hostname_field.confidence,
                "hostname_reason": hostname_field.reason,
                "device_type": final_type,
                "open_ports": open_ports,
                "services": services,
                "banner": banner,
                "owner": final_owner,
                "owner_confidence": owner_field.confidence,
                "owner_source": owner_src,
                "owner_reason": owner_field.reason,
                "identification_methods_tried": methods_tried
            }

        identified_devices: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=min(16, len(raw_devices) or 1)) as executor:
            future_map = {executor.submit(identify_single_device, dev): dev for dev in raw_devices}
            for fut in as_completed(future_map):
                try:
                    identified_devices.append(fut.result())
                except Exception:
                    pass

        # Sort results logically by IP
        try:
            identified_devices.sort(key=lambda d: ipaddress.IPv4Address(d["ip"]))
        except Exception:
            pass

        return identified_devices


def render_table(devices: List[Dict[str, Any]], net_info: Dict[str, Any], scan_duration: float) -> None:
    """Renders formatted console output."""
    sep = "=" * 125
    thin_sep = "-" * 125

    print(sep)
    print(f" NetScope Pro - Network Device Identification Engine v2.0")
    print(sep)
    print(f" Target Subnet  : {net_info.get('network_cidr')} ({net_info.get('interface_name', 'Active')})")
    print(f" Local Machine  : {net_info.get('local_ip')} | Gateway: {net_info.get('gateway_ip')}")
    print(f" Devices Found  : {len(devices)} active host(s) in {scan_duration:.2f}s")
    print(thin_sep)
    print(f" {'IP Address':<16} {'MAC Address':<18} {'Vendor':<32} {'Device Type':<32} {'Open Ports':<20}")
    print(f" {'  [Hostname]':<35} {'[Owner / User]':<32} {'[Methods Tried]':<50}")
    print(thin_sep)

    for dev in devices:
        ip = dev["ip"]
        mac = dev["mac"]
        vendor = dev["vendor"][:30]
        hostname = dev["hostname"][:30]
        dtype = dev["device_type"][:30]
        owner = dev["owner"][:28]
        ports_str = ", ".join(str(p) for p in dev.get("open_ports", [])) or "None detected"
        methods = ", ".join(dev["identification_methods_tried"][:4])

        print(f" {ip:<16} {mac:<18} {vendor:<32} {dtype:<32} {ports_str:<20}")
        print(f"   Host : {hostname:<28} User: {owner:<26} Methods: {methods}")
        if dev.get("vendor_reason") and "random" in dev.get("vendor_reason", "").lower():
            print(f"   * Privacy: {dev['vendor_reason']}")
        if dev.get("banner"):
            print(f"   * Service Banner: {dev['banner']}")
        print(thin_sep)


def main():
    parser = argparse.ArgumentParser(
        description="NetScope Pro - Accurate Network Device Identification Module"
    )
    parser.add_argument(
        "--target", "-t",
        help="Target IP, range, or CIDR (e.g. 192.168.1.0/24 or 192.168.1.1-25). Defaults to local subnet."
    )
    parser.add_argument(
        "--oui-file",
        help="Path to custom IEEE OUI database file (oui.txt / oui_database.txt)."
    )
    parser.add_argument(
        "--no-online",
        action="store_true",
        help="Disable online MAC vendor lookup fallback (offline/air-gapped mode)."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.5,
        help="Per-method network timeout in seconds (default: 2.5)."
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=50,
        help="Maximum discovery threads (default: 50)."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results in JSON format matching project specification."
    )
    parser.add_argument(
        "--output", "-o",
        help="Save JSON results to specified file path."
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch the interactive local web dashboard."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Port for the web dashboard (default: 5000)."
    )

    args = parser.parse_args()

    if args.web:
        from network_scanner.web.app import run_server
        run_server(host="127.0.0.1", port=args.port)
        return

    app = NetworkScannerApp(
        oui_file=args.oui_file,
        enable_online_fallback=not args.no_online,
        timeout=args.timeout,
        threads=args.threads
    )

    net_info = app.discovery.get_default_network_info()
    target_cidr = args.target or net_info["network_cidr"]

    t0 = time.time()
    devices = app.scan_and_identify(target_cidr)
    duration = time.time() - t0

    if args.json:
        print(json.dumps(devices, indent=2))
    else:
        render_table(devices, net_info, duration)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(devices, f, indent=2)
            if not args.json:
                print(f"\n[+] Results successfully written to: {args.output}")
        except Exception as e:
            print(f"\n[-] Failed to save output to {args.output}: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
