"""
NetScope Pro - Web Server Launcher
Starts the local Flask web dashboard.
"""

import sys
import os
import argparse

# Ensure project root is on sys.path
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from network_scanner.web.app import run_server

def main():
    parser = argparse.ArgumentParser(description="NetScope Pro - Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port to bind (default: 5000)")
    parser.add_argument("--debug", action="store_true", help="Run with Flask debug mode")
    args = parser.parse_args()

    run_server(host=args.host, port=args.port, debug=args.debug)

if __name__ == "__main__":
    main()
