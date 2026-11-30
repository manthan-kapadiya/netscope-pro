"""
Confidence Scorer Module
Defines standardized confidence levels, scoring rules, and structured field
containers for network device identification (vendor, hostname, owner).

Strict Rules:
- Never fabricate confidence scores or values.
- Never guess or extrapolate beyond legitimate data sources.
"""

from enum import Enum
from typing import Dict, Any, Optional


class ConfidenceLevel(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NOT_AVAILABLE = "N/A"

    def __str__(self) -> str:
        return self.value


class IdentificationField:
    """
    Standardized container for any identified attribute.
    Carries:
      - value: The detected string (e.g. vendor name, hostname, username)
      - source: The method/protocol used (e.g. 'Wireshark manuf DB', 'NetBIOS', 'rDNS')
      - confidence: High, Medium, Low, or N/A
      - reason: Explanation if identification failed or special note (e.g. why randomized)
    """

    def __init__(
        self,
        value: str,
        source: str = "None",
        confidence: str = ConfidenceLevel.NOT_AVAILABLE.value,
        reason: str = ""
    ):
        self.value = value or "Not available"
        self.source = source or "None"
        if isinstance(confidence, ConfidenceLevel):
            self.confidence = confidence.value
        else:
            self.confidence = str(confidence)
        self.reason = reason or ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "value": self.value,
            "source": self.source,
            "confidence": self.confidence,
            "reason": self.reason
        }

    def __repr__(self) -> str:
        return (
            f"<IdentificationField value={self.value!r} source={self.source!r} "
            f"confidence={self.confidence!r} reason={self.reason!r}>"
        )
