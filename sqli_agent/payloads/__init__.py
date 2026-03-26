"""SQLi Agent - Payloads subpackage."""

import json
from pathlib import Path
from typing import List, Dict


def load_payloads() -> Dict:
    """Load SQLi payloads from JSON file."""
    payloads_file = Path(__file__).parent / "sqli_payloads.json"
    with open(payloads_file, "r") as f:
        return json.load(f)


def get_all_payloads() -> List[Dict]:
    """Get all payloads as a flat list."""
    data = load_payloads()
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
    data = load_payloads()
    if technique not in data["payloads"]:
        raise ValueError(f"Unknown technique: {technique}. Valid: {list(data['payloads'].keys())}")

    info = data["payloads"][technique]
    return [{
        "technique": technique,
        "technique_description": info["description"],
        "detection_method": info["detection_method"],
        **payload
    } for payload in info["payloads"]]


__all__ = ["load_payloads", "get_all_payloads", "get_payloads_by_technique"]
