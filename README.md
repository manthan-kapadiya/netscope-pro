# NetScope Pro

**Python-Based Network Discovery, Device Identification & Monitoring Tool**

NetScope Pro is a Python-based network discovery and monitoring application designed to identify devices connected to a local network and display useful information through a web-based dashboard.

## Features

- Network and host discovery
- IP and MAC address identification
- MAC vendor identification
- Hostname resolution
- Device type classification
- Open port and service detection
- Device owner identification (where supported)
- Confidence-based identification
- Web-based monitoring dashboard
- Device search and filtering
- Custom device labels
- JSON and CSV export

## Technology Stack

- Python
- Flask
- Scapy
- Nmap
- Wireshark manuf database integration
- HTML, CSS and JavaScript

## Project Structure

```text
NetScope-Pro/
├── network_scanner/
│   ├── core/
│   ├── web/
│   ├── utils/
│   ├── data/
│   └── main.py
├── core/
├── data/
├── tests/
├── main.py
├── web_server.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation

1. Clone the repository:

```bash
git clone https://github.com/manthan-kapadiya/netscope-pro.git
cd netscope-pro
```

2. Create a virtual environment:

```bash
python -m venv .venv
```

3. Activate it on Windows:

```bash
.venv\Scripts\activate
```

4. Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

Run the application using the appropriate entry point:

```bash
python main.py --help
```

For the web dashboard:

```bash
python main.py --web
```

Check the command-line help if your local version uses different options.

## Security & Responsible Use

NetScope Pro is intended for authorized network discovery, monitoring, and educational cybersecurity testing.

Only scan networks and devices for which you have permission.

## Developer

**Manthan Kapadiya**

Cybersecurity Student | Python | Network Security

GitHub: https://github.com/manthan-kapadiya

---

*NetScope Pro — Network visibility through practical cybersecurity tools.*# netscope-pro

## Dashboard Preview

![NetScope Pro Dashboard](docs/screenshots/dashboard.png)
