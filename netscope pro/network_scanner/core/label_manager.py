"""
Device Label & Custom Brand Manager

Allows users to assign persistent custom names, manufacturers (e.g. Samsung, Realme, iPhone, HP Victus),
owners, and device types to specific hardware MAC addresses.
Persisted in `data/device_labels.json`.
"""

import os
import json
import re
from typing import Dict, Any, Optional

LABELS_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data",
    "device_labels.json"
)


class LabelManager:
    """
    Manages persistent user-defined device labels and company tags.
    """

    _labels_cache: Optional[Dict[str, Dict[str, str]]] = None

    @classmethod
    def _ensure_loaded(cls) -> None:
        if cls._labels_cache is None:
            cls._labels_cache = {}
            if os.path.isfile(LABELS_FILE):
                try:
                    with open(LABELS_FILE, "r", encoding="utf-8") as f:
                        cls._labels_cache = json.load(f)
                except Exception:
                    cls._labels_cache = {}

    @classmethod
    def normalize_mac(cls, mac: str) -> str:
        if not mac:
            return ""
        cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
        if len(cleaned) == 12:
            return ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))
        return mac.upper()

    @classmethod
    def get_label(cls, mac: str) -> Optional[Dict[str, str]]:
        cls._ensure_loaded()
        norm_mac = cls.normalize_mac(mac)
        return cls._labels_cache.get(norm_mac)

    @classmethod
    def set_label(
        cls,
        mac: str,
        name: str = "",
        vendor: str = "",
        owner: str = "",
        device_type: str = ""
    ) -> Dict[str, str]:
        cls._ensure_loaded()
        norm_mac = cls.normalize_mac(mac)
        if not norm_mac:
            raise ValueError("Invalid MAC address")

        entry = {
            "name": name.strip(),
            "vendor": vendor.strip(),
            "owner": owner.strip(),
            "device_type": device_type.strip()
        }
        cls._labels_cache[norm_mac] = entry

        # Save to file
        os.makedirs(os.path.dirname(LABELS_FILE), exist_ok=True)
        try:
            with open(LABELS_FILE, "w", encoding="utf-8") as f:
                json.dump(cls._labels_cache, f, indent=2)
        except Exception as e:
            print(f"Warning: Failed to save device labels to {LABELS_FILE}: {e}")

        return entry

    @classmethod
    def get_all_labels(cls) -> Dict[str, Dict[str, str]]:
        cls._ensure_loaded()
        return dict(cls._labels_cache)
