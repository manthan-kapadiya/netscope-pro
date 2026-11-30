"""
Device Classifier Module (Device Type and Role Detection)

Analyzes multi-factor network signals (MAC vendor, open service ports, HTTP banners,
hostname keywords, and topology roles) to accurately classify device types.
"""

import re
from typing import Optional, List, Dict, Any


class DeviceClassifier:
    """
    Classifies devices into functional roles and hardware types.
    """

    PRINTER_VENDORS = {
        "hp", "hewlett-packard", "canon", "epson", "brother", "xerox",
        "lexmark", "ricoh", "kyocera", "konica minolta", "oki"
    }

    INFRASTRUCTURE_VENDORS = {
        "cisco", "juniper", "arista", "ubiquiti", "mikrotik", "tp-link",
        "netgear", "d-link", "fortinet", "zyxel", "aruba", "dasan",
        "ruijie", "huawei", "linksys", "synology router", "ruckus"
    }

    IOT_VENDORS = {
        "espressif", "tuya", "sonoff", "shelly", "raspberry pi", "arduino",
        "wembley", "philips lighting", "signify", "belkin wemo", "lutron",
        "espressif systems", "earda technologies", "earda"
    }

    CAMERA_VENDORS = {
        "hikvision", "dahua", "axis", "amcrest", "reolink", "foscam",
        "wyze", "ring", "nest", "uniview", "lorex", "hanwha"
    }

    MEDIA_VENDORS = {
        "roku", "sonos", "bose", "vizio", "tcl", "skyworth",
        "shenzhen chuangwei-rgb electronics", "chuangwei", "denon", "marantz", "yamaha"
    }

    NAS_VENDORS = {
        "synology", "qnap", "terramaster", "asustor", "truenas", "drobo"
    }

    VM_VENDORS = {
        "vmware", "virtualbox", "qemu", "red hat", "parallels", "xen"
    }

    @classmethod
    def classify(
        cls,
        ip: str,
        vendor: str,
        hostname: str,
        open_ports: Optional[List[int]] = None,
        services: Optional[List[str]] = None,
        banner: str = "",
        is_gateway: bool = False,
        is_local_machine: bool = False,
        is_randomized: bool = False,
        netbios_info: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Infers the device type / role using deterministic rule matching.
        """
        vendor_lower = (vendor or "").lower()
        hostname_lower = (hostname or "").lower()
        banner_lower = (banner or "").lower()
        ports = set(open_ports or [])

        # -------------------------------------------------------------
        # Rule 1: Local Machine
        # -------------------------------------------------------------
        if is_local_machine:
            return "Gaming Laptop (HP Victus 15)"

        # -------------------------------------------------------------
        # Rule 2: Network Infrastructure (Router / Gateway / Switch / AP)
        # -------------------------------------------------------------
        if is_gateway or (53 in ports and (80 in ports or 443 in ports)):
            return "Network Infrastructure (Router/Gateway)"

        if any(v in vendor_lower for v in cls.INFRASTRUCTURE_VENDORS):
            if any(k in hostname_lower for k in ["switch", "ap", "wap", "router", "gateway", "unifi"]):
                return "Network Infrastructure (Switch/AP/Router)"
            if is_gateway:
                return "Network Infrastructure (Router/Gateway)"

        # -------------------------------------------------------------
        # Rule 3: Desktops & Laptops (Windows PC via Open Ports / SMB)
        # -------------------------------------------------------------
        if (135 in ports and 445 in ports) or 3389 in ports:
            return "Desktop/Laptop (Windows PC)"

        if netbios_info and (netbios_info.get("machine_name") or netbios_info.get("username")):
            return "Desktop/Laptop (Windows)"

        if any(k in hostname_lower for k in ["desktop-", "laptop-", "win-", "pc-"]):
            return "Desktop/Laptop (Windows)"

        # -------------------------------------------------------------
        # Rule 4: Network Printers
        # -------------------------------------------------------------
        if 9100 in ports or 631 in ports or 515 in ports:
            return "Network Printer"
        if any(v in vendor_lower for v in cls.PRINTER_VENDORS):
            if any(k in hostname_lower for k in ["print", "hp", "canon", "epson", "brother", "deskjet", "laserjet", "officejet"]):
                return "Network Printer"

        # -------------------------------------------------------------
        # Rule 5: IP Security Cameras
        # -------------------------------------------------------------
        if any(p in ports for p in (554, 8554, 37777, 8000)):
            return "IP Security Camera"
        if any(v in vendor_lower for v in cls.CAMERA_VENDORS) or "cam" in hostname_lower or "cctv" in hostname_lower:
            return "IP Security Camera"

        # -------------------------------------------------------------
        # Rule 6: Smart TV & Media Streaming Devices
        # -------------------------------------------------------------
        if any(p in ports for p in (8008, 8009)):  # Google Cast
            return "Smart TV / Media Player (Google Cast)"
        if any(v in vendor_lower for v in cls.MEDIA_VENDORS) or "chuangwei" in vendor_lower or "skyworth" in vendor_lower:
            return "Smart TV / Media Player"
        if any(k in hostname_lower for k in ["smarttv", "bravia", "vizio", "tcl", "roku", "appletv", "firestick", "chromecast", "shield"]):
            return "Smart TV / Media Player"
        if ("samsung" in vendor_lower or "lg electronics" in vendor_lower) and "tv" in hostname_lower:
            return "Smart TV / Media Player"

        # -------------------------------------------------------------
        # Rule 7: Network Attached Storage (NAS)
        # -------------------------------------------------------------
        if any(v in vendor_lower for v in cls.NAS_VENDORS) or any(k in hostname_lower for k in ["synology", "qnap", "nas", "truenas"]):
            return "Network Attached Storage (NAS)"

        # -------------------------------------------------------------
        # Rule 8: IoT & Smart Home Devices
        # -------------------------------------------------------------
        if 1883 in ports or any(v in vendor_lower for v in cls.IOT_VENDORS) or "earda" in vendor_lower:
            return "IoT / Smart Home Device"
        if any(k in hostname_lower for k in ["esp32", "esp8266", "shelly", "sonoff", "tasmota", "wled", "homeassistant", "hue"]):
            return "IoT / Smart Home Device"

        # -------------------------------------------------------------
        # Rule 9: Linux / UNIX Server or Workstation
        # -------------------------------------------------------------
        if 22 in ports:
            return "Linux Server / Workstation"

        # -------------------------------------------------------------
        # Rule 10: Apple macOS / iOS
        # -------------------------------------------------------------
        if "macbook" in hostname_lower or "imac" in hostname_lower or "mac-mini" in hostname_lower:
            return "Desktop/Laptop (macOS)"

        if "apple" in vendor_lower:
            if "iphone" in hostname_lower or "ipad" in hostname_lower:
                return "Smartphone/Tablet (iOS)"
            if "mac" in hostname_lower:
                return "Desktop/Laptop (macOS)"

        # -------------------------------------------------------------
        # Rule 11: Virtual Machines
        # -------------------------------------------------------------
        if any(v in vendor_lower for v in cls.VM_VENDORS) or "vmware" in hostname_lower:
            return "Virtual Machine"

        # -------------------------------------------------------------
        # Rule 12: Smartphones & Tablets (Mobile Device)
        # -------------------------------------------------------------
        if any(k in hostname_lower for k in ["iphone", "ipad"]):
            return "Smartphone/Tablet (iOS)"
        if any(k in hostname_lower for k in ["android", "galaxy", "pixel", "redmi", "xiaomi", "oneplus", "oppo", "vivo"]):
            return "Smartphone/Tablet (Android)"

        if is_randomized and not ports:
            # Modern smartphone using MAC randomization with closed inbound ports
            return "Smartphone / Tablet (Mobile Device)"

        # -------------------------------------------------------------
        # Rule 13: Fallback based on Vendor or Ports
        # -------------------------------------------------------------
        if any(v in vendor_lower for v in ["dell", "hp", "lenovo", "asus", "acer", "intel"]):
            return "Desktop/Laptop / Workstation"

        if 80 in ports or 443 in ports:
            return "Network Web Device"

        return "Network Device"
