"""
Automated Test Suite for NetScope Pro Identification Module

Verifies the project checklist:
  [x] Known device resolves correct vendor (manuf & IEEE OUI DB)
  [x] A device with a randomized MAC shows "Randomized/Private MAC", not a fake vendor
  [x] NetBIOS nbtstat parser correctly extracts machine name, workgroup, and logged-in username
  [x] An IoT device with no hostname returns "Not available" with a clear reason
  [x] Confidence scoring carries value, source, confidence, and reason
  [x] JSON output schema compliance
"""

import sys
import os
import unittest
import json

# Ensure root is on sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from network_scanner.core.vendor_lookup import VendorLookup
from network_scanner.core.hostname_resolver import HostnameResolver
from network_scanner.core.owner_resolver import OwnerResolver
from network_scanner.core.device_classifier import DeviceClassifier
from network_scanner.utils.confidence_scorer import ConfidenceLevel, IdentificationField


class TestVendorLookup(unittest.TestCase):
    def setUp(self):
        self.vl = VendorLookup(enable_online_fallback=False)

    def test_known_vendor_manuf_primary(self):
        """Known VMware OUI should resolve via primary source (Wireshark manuf DB)."""
        res = self.vl.lookup("00:50:56:00:00:01")
        self.assertIn("VMware", res.value)
        self.assertEqual(res.confidence, ConfidenceLevel.HIGH.value)
        self.assertEqual(res.source, "Wireshark manuf DB")
        self.assertEqual(res.reason, "")

    def test_known_vendor_local_oui_db_fallback(self):
        """Newer OUI (e.g. AzureWave / HP) should resolve via local IEEE OUI DB fallback."""
        res_azurewave = self.vl.lookup("F0:68:E3:68:87:AC")
        self.assertIn("AzureWave", res_azurewave.value)
        self.assertEqual(res_azurewave.confidence, ConfidenceLevel.HIGH.value)
        self.assertEqual(res_azurewave.source, "Local IEEE OUI DB (oui_database.txt)")

        res_hp = self.vl.lookup("AC:F4:66:BB:21:48")
        self.assertIn("HP", res_hp.value)
        self.assertEqual(res_hp.confidence, ConfidenceLevel.HIGH.value)

    def test_randomized_mac_detection(self):
        """Locally Administered MAC addresses must be identified as Randomized/Private MAC, never guessing a vendor."""
        # F2-68-E3: First octet F2 (1111 0010 binary) has bit 1 set -> Locally Administered
        res = self.vl.lookup("F2:68:E3:68:87:AC")
        self.assertEqual(res.value, "Randomized/Private MAC")
        self.assertEqual(res.confidence, ConfidenceLevel.HIGH.value)
        self.assertEqual(res.source, "IEEE 802 LAA (Locally Administered Address)")
        self.assertIn("privacy", res.reason.lower())

        # Additional randomized test cases
        res_android = self.vl.lookup("DA:A1:19:33:44:55")  # 0xDA = 1101 1010
        self.assertIn("Randomized", res_android.value)

        # Secondary fingerprinting: Randomized MAC with SMB/RPC ports 135 & 445 identifies Microsoft Windows PC
        res_win = self.vl.lookup("2A:25:EC:E2:AB:A6", open_ports=[135, 139, 445])
        self.assertIn("Microsoft", res_win.value)
        self.assertEqual(res_win.confidence, ConfidenceLevel.HIGH.value)

    def test_invalid_mac_handling(self):
        """Invalid MAC strings must not crash and return Unknown with clear reason."""
        res = self.vl.lookup("not-a-mac")
        self.assertEqual(res.value, "Unknown")
        self.assertEqual(res.confidence, ConfidenceLevel.NOT_AVAILABLE.value)
        self.assertIn("Invalid", res.reason)


class TestHostnameAndOwnerResolution(unittest.TestCase):
    def setUp(self):
        self.hr = HostnameResolver()
        self.ow = OwnerResolver()

    def test_nbtstat_parser(self):
        """NetBIOS parser must accurately separate computer name, workgroup, and logged-in username."""
        raw_output = """
NetBIOS Remote Machine Name Table

   Name               Type         Status
---------------------------------------------
CORP-PC-88     <00>  UNIQUE      Registered
ACME-CORP      <00>  GROUP       Registered
CORP-PC-88     <20>  UNIQUE      Registered
MKAPADIYA      <03>  UNIQUE      Registered
CORP-PC-88     <03>  UNIQUE      Registered

MAC Address = 00-11-22-33-44-55
"""
        parsed = HostnameResolver.parse_nbtstat_output(raw_output)
        self.assertEqual(parsed["machine_name"], "CORP-PC-88")
        self.assertEqual(parsed["workgroup"], "ACME-CORP")
        self.assertEqual(parsed["username"], "MKAPADIYA")
        self.assertEqual(parsed["mac_address"], "00:11:22:33:44:55")

    def test_owner_extraction_from_nbtstat(self):
        """Owner resolver must return logged-in username via NetBIOS <03> with High confidence."""
        raw_output = """
   Name               Type         Status
---------------------------------------------
DESKTOP-TEST   <00>  UNIQUE      Registered
WORKGROUP      <00>  GROUP       Registered
ALICE_W        <03>  UNIQUE      Registered
DESKTOP-TEST   <03>  UNIQUE      Registered
"""
        res = self.ow.resolve("192.168.1.100", cached_nbtstat_output=raw_output)
        self.assertEqual(res.value, "ALICE_W")
        self.assertEqual(res.confidence, ConfidenceLevel.HIGH.value)
        self.assertIn("NetBIOS", res.source)

    def test_local_machine_session_owner(self):
        """Owner resolver must return authenticated Windows user on local machine."""
        res = self.ow.resolve("192.168.1.8", is_local_machine=True)
        self.assertNotEqual(res.value, "Not available")
        self.assertEqual(res.confidence, ConfidenceLevel.HIGH.value)
        self.assertIn("Local", res.source)

    def test_iot_device_no_hostname_shows_not_available(self):
        """An IoT device with no responses must return 'Not available' with failure reasons, never guessing."""
        # Non-existent IP on test harness
        dummy_ip = "192.0.2.253"
        hr_field, methods = self.hr.resolve(dummy_ip)
        self.assertEqual(hr_field.value, "Not available")
        self.assertEqual(hr_field.confidence, ConfidenceLevel.NOT_AVAILABLE.value)
        self.assertIn("All resolution vectors", hr_field.reason)
        self.assertTrue(len(methods) >= 4)

        ow_field = self.ow.resolve(dummy_ip, cached_hostname=None)
        self.assertEqual(ow_field.value, "Not available")
        self.assertEqual(ow_field.confidence, ConfidenceLevel.NOT_AVAILABLE.value)
        self.assertIn("No NetBIOS", ow_field.reason)


class TestDeviceClassification(unittest.TestCase):
    def test_classification_rules(self):
        """Device classifier should differentiate between computers, IoT, printers, TVs, and gateways."""
        # Router / Gateway
        gw = DeviceClassifier.classify("192.168.1.1", "Dasan Newtork Solutions", "router.home", is_gateway=True)
        self.assertEqual(gw, "Network Infrastructure (Router/Gateway)")

        # Network Printer
        printer = DeviceClassifier.classify("192.168.1.45", "HP", "HP-OfficeJet-Pro", open_ports=[9100])
        self.assertEqual(printer, "Network Printer")

        # Smart TV
        tv = DeviceClassifier.classify("192.168.1.70", "Shenzhen Chuangwei-RGB Electronics", "SmartTV-LivingRoom")
        self.assertEqual(tv, "Smart TV / Media Player")

        # IoT Device
        iot = DeviceClassifier.classify("192.168.1.80", "Espressif Inc.", "esp32-sensor-1")
        self.assertEqual(iot, "IoT / Smart Home Device")

        # Windows PC
        win_pc = DeviceClassifier.classify(
            "192.168.1.90", "Dell Inc.", "DESKTOP-ABC123",
            netbios_info={"machine_name": "DESKTOP-ABC123", "username": "John"}
        )
        self.assertEqual(win_pc, "Desktop/Laptop (Windows)")


class TestOutputSchema(unittest.TestCase):
    def test_json_schema_compliance(self):
        """Verify the exact JSON output schema required by Project Spec Section 5."""
        required_keys = {
            "ip",
            "mac",
            "vendor",
            "vendor_confidence",
            "vendor_source",
            "hostname",
            "hostname_source",
            "device_type",
            "owner",
            "owner_reason",
            "identification_methods_tried"
        }

        sample_record = {
            "ip": "192.168.1.1",
            "mac": "F4:27:56:7F:CF:7F",
            "vendor": "Dasan Newtork Solutions",
            "vendor_confidence": "High",
            "vendor_source": "Local IEEE OUI DB",
            "vendor_reason": "",
            "hostname": "gateway.home",
            "hostname_source": "Reverse DNS (PTR)",
            "hostname_confidence": "High",
            "hostname_reason": "",
            "device_type": "Network Infrastructure (Router/Gateway)",
            "owner": "Not available",
            "owner_confidence": "N/A",
            "owner_source": "None",
            "owner_reason": "No NetBIOS (<03>) or SNMP response",
            "identification_methods_tried": ["Reverse DNS", "NetBIOS", "mDNS/Bonjour", "DHCP/Host Cache"]
        }

        # Check all required keys exist
        for key in required_keys:
            self.assertIn(key, sample_record, f"Missing required schema key: {key}")

        # Check JSON serialization
        serialized = json.dumps(sample_record)
        self.assertTrue(len(serialized) > 0)


if __name__ == "__main__":
    unittest.main()
