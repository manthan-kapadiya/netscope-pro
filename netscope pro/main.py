"""
NetScope Pro - Root Main Runner
Enables running the scanner directly via:
    python main.py [options]
"""

import sys
import os

# Set root directory in sys.path
ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from network_scanner.main import main

if __name__ == "__main__":
    main()
