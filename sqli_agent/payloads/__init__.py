"""Payload management helpers for supported vulnerability scans."""

import json
from pathlib import Path
from typing import List, Dict

from sqli_agent.payloads.xss_source_sync import sync_xss_payloads, write_xss_payloads


PAYLOAD_FILES = {
    "sqli": "sqli_payloads.json",
    "xss": "xss_payloads.json",
}

# function to load payloads  
def load_payloads(vuln_type: str = "sqli") -> Dict:
    """Load payload definitions for a given vulnerability type."""
    payload_file = PAYLOAD_FILES.get(vuln_type)
    if not payload_file:
        raise ValueError(f"Unsupported vulnerability type: {vuln_type}. Valid: {list(PAYLOAD_FILES.keys())}")

    payloads_file = Path(__file__).parent / payload_file
    with open(payloads_file, "r") as f:
        return json.load(f)


def get_all_payloads(vuln_type: str = "sqli") -> List[Dict]:
    """Get all payloads for a vulnerability type as a flat list."""
    data = load_payloads(vuln_type=vuln_type)
    all_payloads = []

    for technique, info in data["payloads"].items():
        for payload in info["payloads"]:
            all_payloads.append({
                "technique": technique,
                "technique_description": info["description"],
                "detection_method": info["detection_method"],
                **payload
            })

    return all_payloads


def get_payloads_by_technique(technique: str) -> List[Dict]:
    """Get payloads for a specific technique."""
    data = load_payloads(vuln_type="sqli")
    if technique not in data["payloads"]:
        raise ValueError(f"Unknown technique: {technique}. Valid: {list(data['payloads'].keys())}")

    info = data["payloads"][technique]
    return [{
        "technique": technique,
        "technique_description": info["description"],
        "detection_method": info["detection_method"],
        **payload
    } for payload in info["payloads"]]


def list_supported_vulnerability_types() -> List[str]:
    """Return supported vulnerability scan types."""
    return list(PAYLOAD_FILES.keys())


__all__ = [
    "load_payloads",
    "get_all_payloads",
    "get_payloads_by_technique",
    "list_supported_vulnerability_types",
    "sync_xss_payloads",
    "write_xss_payloads",
]
