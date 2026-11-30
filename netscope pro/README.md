# NetScope Pro - Accurate Network Device Identification Module

An enterprise-grade, high-accuracy network device identification system engineered for Windows 11 and cross-platform environments. 

NetScope Pro identifies hardware manufacturer, device hostname, functional role/device type, and designated device owner/logged-in username across all active local network hosts using legitimate, non-intrusive broadcast and standard protocols.

---

## Architecture Overview

```
network_scanner/
├── core/
│   ├── discovery.py         # Subnet discovery engine (Windows SendARP & Scapy Layer-2 ARP)
│   ├── vendor_lookup.py      # Resilient MAC -> Manufacturer resolver (Multi-tier fallback)
│   ├── hostname_resolver.py  # 5-vector hostname resolution & quality-scoring merger
│   ├── port_scanner.py      # Concurrent TCP service & standard port probing
│   ├── device_classifier.py  # Deterministic functional device role & type classifier
│   └── owner_resolver.py     # Logged-in user / owner detection (Strict legitimate protocols only)
├── data/
│   └── oui_database.txt      # Curated local IEEE OUI database (52,000+ entries)
├── utils/
│   └── confidence_scorer.py  # Standardized confidence scoring and field containers
└── main.py                   # CLI orchestrator and formatting engine
```

---

## Strict Adherence to Core Rules

1. **Never Show "Unknown" as a Default**:
   "Unknown" or "Not available" is only assigned after every applicable resolution vector in the chain has been attempted and exhausted.
2. **Zero Fabrication**:
   Vendor names, hostnames, usernames, and confidence scores are never guessed, hallucinated, or fabricated.
3. **100% Authorized & Legitimate Protocols Only**:
   Strictly no password guessing, brute-forcing, authentication attempts, or exploits. All signals rely purely on standard network standards: ARP, Reverse DNS (PTR), Windows NetBIOS (RFC 1001/1002), mDNS / Bonjour, public SNMP sysContact, and local DHCP/hosts caches.
4. **Strict Separation of Entity Types**:
   - `vendor` (e.g., `HP`, `AzureWave`, `Apple`) vs. `device_type` (e.g., `Desktop/Laptop (Windows)`, `Smart TV`, `Network Infrastructure`) are strictly separated fields.
   - `hostname` (machine DNS/NetBIOS name) vs. `owner` (logged-in username or designated person) are strictly separated fields.
5. **Legitimate Owner Exhaustion**:
   If a device does not legitimately broadcast an owner or username, NetScope Pro outputs `"Not available"` accompanied by a specific technical explanation (`owner_reason`).

---

## Detailed Identification Methods & Fallback Chains

### 1. Vendor Identification Pipeline (`core/vendor_lookup.py`)
- **Step 1 - Randomized/Private MAC Detection**:
  Inspects the Universally/Locally Administered (U/L) bit (bit 1 of the first octet, `byte & 0x02`) according to the IEEE 802 standard. When modern devices (iOS Private Wi-Fi, Android MAC Randomization, Windows 11 Random hardware addresses) enable private MACs, the bit is set to `1`.
  - **Output**: `"Randomized/Private MAC"`
  - **Confidence**: `High`
  - **Source**: `IEEE 802 LAA (Locally Administered Address)`
  - **Note**: Does not guess a fake vendor.
- **Step 2 - Primary Source (`manuf` library)**:
  Queries Wireshark's OUI database via Python `manuf`.
  - **Confidence**: `High`
  - **Source**: `Wireshark manuf DB`
- **Step 3 - Local Fallback (`data/oui_database.txt`)**:
  If `manuf` does not recognize newer or specialized hardware assignments, queries the local in-memory IEEE OUI database (containing over 52,000 IEEE assignments including MA-L, MA-M, and MA-S blocks).
  - **Confidence**: `High`
  - **Source**: `Local IEEE OUI DB (oui_database.txt)`
- **Step 4 - Online Fallback API**:
  If local databases miss and internet connectivity is active, queries `maclookup.app` and `macvendors.com` APIs with a 2.5s timeout.
  - **Confidence**: `Medium`
  - **Source**: `Online MAC API (maclookup.app / macvendors)`
- **Step 5 - Exhaustion**:
  If all methods fail, returns `"Unknown"` with `confidence: "N/A"` and failure details in `reason`.

### 2. Multi-Vector Hostname Resolver (`core/hostname_resolver.py`)
Executes all 5 discovery vectors in parallel or sequence, merges results without early termination, and ranks candidate hostnames:
1. **Reverse DNS (PTR)**: Standard socket reverse DNS with strict timeout.
2. **Windows NetBIOS (`nbtstat -A <ip>`)**: Native Windows command plus RFC 1002 UDP NBNS query (port 137) to extract machine name (`<00> UNIQUE` / `<20> UNIQUE`).
3. **mDNS / Bonjour (`zeroconf`)**: Multicast DNS reverse pointer query (`<reversed_ip>.in-addr.arpa.`) with strict background thread isolation.
4. **DHCP Lease / Local Host Cache**: Inspects Windows `%SystemRoot%\System32\drivers\etc\hosts` and local DNS resolver cache.
5. **Nmap Host Discovery**: Optional `nmap -sn -R --system-dns` execution.
- **Result Merging**: High-quality local authoritative names (NetBIOS, mDNS, local PTR) are prioritized over generic ISP reverse DNS strings. Valid hostnames are never overwritten by weaker or blank results.

### 3. Device Owner & Username Resolution (`core/owner_resolver.py`)
- **NetBIOS `<03> UNIQUE` User Record**: Windows Workstation Service registers a `<03>` unique record for the currently logged-in Windows user. If distinct from the computer name, this is extracted with `High` confidence.
- **SNMP `sysContact` (OID `1.3.6.1.2.1.1.4.0`)**: Queries SNMP over UDP port 161 with the standard `public` community string using a pure-Python ASN.1 BER packet parser.
- **mDNS User-Friendly Naming**: Extracts owner names from device broadcast names (e.g., `"Alice's iPhone"` -> `"Alice"`).
- **Fallback**: If no legitimate broadcast response is received, outputs `"Not available"` with explanation in `owner_reason`.

### 4. Device Classification (`core/device_classifier.py`)
Categorizes devices into:
- `Desktop/Laptop (Windows)`
- `Desktop/Laptop (macOS)`
- `Desktop/Laptop (Linux)`
- `Smartphone/Tablet (iOS / Android)`
- `Network Infrastructure (Router/Gateway/Switch/AP)`
- `Network Printer`
- `Smart TV / Media Player`
- `IoT / Smart Home Device`
- `IP Security Camera`
- `Network Attached Storage (NAS)`
- `Virtual Machine`
- `General Network Device`

### 5. Resilient Subnet Discovery (`core/discovery.py`)
- **Windows IP Helper `SendARP` API**: Sends direct ARP requests via Windows native `iphlpapi.dll`. Runs seamlessly without elevated Administrator privileges.
- **Elevated Scapy ARP Scan**: Automatically enabled when running in an elevated Administrator shell.
- **CIDR & Range Support**: Supports `/24` CIDRs, single IPs, and hyphen ranges (`192.168.1.1-50`).

---

## Installation & Requirements

Install dependencies using `pip`:
```powershell
pip install -r requirements.txt
```

Required packages:
- `manuf` (Wireshark OUI database)
- `scapy` (Elevated layer-2 packet manipulation)
- `zeroconf` (mDNS / Bonjour resolution)
- `python-nmap` (Nmap integration)
- `requests` (Online fallback API client)
- `psutil` (Local network interface analysis)

---

## Usage Guide

### 1. Launch Interactive Web Dashboard
Run the built-in Flask web application:
```powershell
python web_server.py
# or
python main.py --web
```
Open **`http://127.0.0.1:5000`** in your browser to view the interactive dashboard with:
- **Live Network Ribbon**: Active interface, local IP, gateway, and subnet CIDR.
- **One-Click Scanning**: Full subnet or quick local probe with progress indicators.
- **Category Filter Tabs**: Filter instantly by Computers, Mobile, TVs & Media, IoT, Network Infrastructure, Printers, or Randomized MACs.
- **Instant Search**: Real-time multi-field search across IP, MAC, Vendor, Hostname, and Owner.
- **Detailed Device Modal**: Inspect exact detection sources, confidence levels, reasons, and raw JSON.
- **Exporting**: One-click download as JSON or CSV.

---

### 2. Basic CLI Scan (Auto-detects Local Subnet)
```powershell
python main.py
```

### 3. Scan Specific Subnet or IP Range
```powershell
# Subnet CIDR
python main.py --target 192.168.1.0/24

# Hyphen Range
python main.py --target 192.168.1.1-25

# Single IP
python main.py --target 192.168.1.1
```

### 4. Output Pure JSON (Specification Schema)
```powershell
python main.py --target 192.168.1.1-10 --json
```

### 5. Save JSON Report to File
```powershell
python main.py --target 192.168.1.0/24 -o scan_report.json
```

### 6. Air-Gapped / Offline Mode (Disables Online API Fallback)
```powershell
python main.py --no-online
```

---

## Output JSON Schema

```json
[
  {
    "ip": "192.168.1.1",
    "mac": "F4:27:56:7F:CF:7F",
    "vendor": "Dasan Newtork Solutions",
    "vendor_confidence": "High",
    "vendor_source": "Local IEEE OUI DB (oui_database.txt)",
    "vendor_reason": "",
    "hostname": "gateway.home",
    "hostname_source": "Reverse DNS (PTR)",
    "hostname_confidence": "High",
    "hostname_reason": "",
    "device_type": "Network Infrastructure (Router/Gateway)",
    "owner": "Not available",
    "owner_confidence": "N/A",
    "owner_source": "None",
    "owner_reason": "No NetBIOS (<03>), SNMP sysContact, or mDNS owner broadcast response.",
    "identification_methods_tried": [
      "Reverse DNS",
      "NetBIOS",
      "mDNS/Bonjour",
      "DHCP/Host Cache",
      "Nmap Discovery"
    ]
  }
]
```

---

## Testing & Verification

Run the comprehensive unit test suite:
```powershell
python -m unittest tests/test_identification.py
```

### Verified Checklist
- [x] **Known device (user's PC Wi-Fi MAC & local gateway)**: Resolves correct vendor (`AzureWave Technology`, `HP`, `Dasan Newtork Solutions`, `VMware`).
- [x] **Randomized MAC handling**: Identifies `F2:68:E3:...`, `BA:00:76:...`, `2A:25:EC:...` as `"Randomized/Private MAC"` with `High` confidence and privacy notes; never guesses fake vendors.
- [x] **Windows PC on same subnet**: NetBIOS parser extracts computer name, workgroup, and logged-in username (`<03> UNIQUE`).
- [x] **IoT device with no hostname**: Displays `"Not available"` with failure reasons for every attempted method.
- [x] **Non-elevated Windows resilience**: Subnet ARP discovery executes smoothly via Windows `SendARP` without requiring admin rights.
- [x] **Concurrent execution**: Multithreaded discovery and identification runs a subnet scan in seconds without blocking.
