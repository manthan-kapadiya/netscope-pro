"""
NetScope Pro - Web Dashboard & REST API Server
Provides an interactive local web interface for network scanning and device identification.
"""

import os
import sys
import io
import csv
import json
import time
from typing import Dict, Any, List, Optional
from flask import Flask, render_template, request, jsonify, Response, send_file

# Ensure project root is on sys.path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from network_scanner.main import NetworkScannerApp
from network_scanner.core.discovery import NetworkDiscovery
from network_scanner.core.label_manager import LabelManager

app = Flask(
    __name__,
    template_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates"),
    static_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
)

# Global in-memory cache of scan results and status
SCAN_STATE = {
    "is_scanning": False,
    "last_scan_time": None,
    "target_cidr": "",
    "devices": [],
    "error": None
}


@app.route("/")
def index():
    """Serves the main dashboard application."""
    net_info = NetworkDiscovery.get_default_network_info()
    return render_template(
        "index.html",
        net_info=net_info,
        last_scan=SCAN_STATE["last_scan_time"],
        device_count=len(SCAN_STATE["devices"])
    )


@app.route("/api/info", methods=["GET"])
def get_network_info():
    """Returns local network interface details and detected subnet."""
    try:
        info = NetworkDiscovery.get_default_network_info()
        return jsonify({"success": True, "info": info})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan", methods=["POST"])
def run_scan():
    """
    Executes a network scan and deep identification.
    Payload: {
        "target": "192.168.1.0/24" (optional, defaults to local subnet),
        "timeout": 2.5,
        "enable_online": true
    }
    """
    if SCAN_STATE["is_scanning"]:
        return jsonify({"success": False, "error": "A scan is already in progress."}), 409

    data = request.get_json(silent=True) or {}
    target = data.get("target", "").strip() or None
    timeout = float(data.get("timeout", 2.5))
    enable_online = bool(data.get("enable_online", True))

    SCAN_STATE["is_scanning"] = True
    SCAN_STATE["error"] = None

    t0 = time.time()
    try:
        scanner = NetworkScannerApp(
            enable_online_fallback=enable_online,
            timeout=timeout,
            threads=50
        )
        net_info = scanner.discovery.get_default_network_info()
        target_cidr = target or net_info["network_cidr"]

        devices = scanner.scan_and_identify(target_cidr)

        SCAN_STATE["devices"] = devices
        SCAN_STATE["target_cidr"] = target_cidr
        SCAN_STATE["last_scan_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        duration = time.time() - t0

        return jsonify({
            "success": True,
            "target": target_cidr,
            "duration_seconds": round(duration, 2),
            "device_count": len(devices),
            "devices": devices
        })
    except Exception as e:
        SCAN_STATE["error"] = str(e)
        return jsonify({"success": False, "error": str(e)}), 500
    finally:
        SCAN_STATE["is_scanning"] = False


@app.route("/api/latest", methods=["GET"])
def get_latest_results():
    """Returns cached results from the most recent scan."""
    return jsonify({
        "success": True,
        "is_scanning": SCAN_STATE["is_scanning"],
        "last_scan_time": SCAN_STATE["last_scan_time"],
        "target_cidr": SCAN_STATE["target_cidr"],
        "devices": SCAN_STATE["devices"],
        "error": SCAN_STATE["error"]
    })


@app.route("/api/labels", methods=["GET", "POST"])
def manage_labels():
    """Gets or sets custom user labels for devices."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        mac = data.get("mac", "")
        name = data.get("name", "")
        vendor = data.get("vendor", "")
        owner = data.get("owner", "")
        device_type = data.get("device_type", "")

        if not mac:
            return jsonify({"success": False, "error": "MAC address is required"}), 400

        saved = LabelManager.set_label(
            mac=mac,
            name=name,
            vendor=vendor,
            owner=owner,
            device_type=device_type
        )

        # Update in-memory scan state for immediate UI reflection
        norm_mac = LabelManager.normalize_mac(mac)
        for dev in SCAN_STATE["devices"]:
            if LabelManager.normalize_mac(dev.get("mac", "")) == norm_mac:
                if vendor:
                    dev["vendor"] = vendor
                    dev["vendor_source"] = "Custom User Label"
                if name:
                    dev["hostname"] = name
                if owner:
                    dev["owner"] = owner
                    dev["owner_source"] = "Custom User Label"
                if device_type:
                    dev["device_type"] = device_type

        return jsonify({"success": True, "label": saved})

    return jsonify({"success": True, "labels": LabelManager.get_all_labels()})


@app.route("/api/export/json", methods=["GET"])
def export_json():
    """Exports current scan results as downloadable JSON."""
    data = json.dumps(SCAN_STATE["devices"], indent=2)
    filename = f"netscope_scan_{int(time.time())}.json"
    return Response(
        data,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment;filename={filename}"}
    )


@app.route("/api/export/csv", methods=["GET"])
def export_csv():
    """Exports current scan results as downloadable CSV."""
    si = io.StringIO()
    cw = csv.writer(si)
    cw.writerow([
        "IP Address",
        "MAC Address",
        "Vendor",
        "Vendor Confidence",
        "Vendor Source",
        "Vendor Reason",
        "Hostname",
        "Hostname Confidence",
        "Hostname Source",
        "Hostname Reason",
        "Device Type",
        "Open Ports",
        "Services",
        "Owner/User",
        "Owner Confidence",
        "Owner Source",
        "Owner Reason",
        "Methods Tried"
    ])

    for dev in SCAN_STATE["devices"]:
        cw.writerow([
            dev.get("ip", ""),
            dev.get("mac", ""),
            dev.get("vendor", ""),
            dev.get("vendor_confidence", ""),
            dev.get("vendor_source", ""),
            dev.get("vendor_reason", ""),
            dev.get("hostname", ""),
            dev.get("hostname_confidence", ""),
            dev.get("hostname_source", ""),
            dev.get("hostname_reason", ""),
            dev.get("device_type", ""),
            ", ".join(str(p) for p in dev.get("open_ports", [])),
            ", ".join(dev.get("services", [])),
            dev.get("owner", ""),
            dev.get("owner_confidence", ""),
            dev.get("owner_source", ""),
            dev.get("owner_reason", ""),
            ", ".join(dev.get("identification_methods_tried", []))
        ])

    filename = f"netscope_scan_{int(time.time())}.csv"
    return Response(
        si.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename={filename}"}
    )


def run_server(host="127.0.0.1", port=5000, debug=False):
    """Starts the Flask web application."""
    print(f"\n=======================================================")
    print(f" NetScope Pro - Web Dashboard Starting")
    print(f" Web UI available at: http://{host}:{port}")
    print(f"=======================================================\n")
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    run_server()
