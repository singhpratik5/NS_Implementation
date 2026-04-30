"""XSS payload synchronization utilities.

This module fetches payloals from a single, canonical source.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Tuple

import requests


# Single canonical payload source for standardized XSS testing.
STANDARD_XSS_SOURCE = "https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/attack/xss/xss-rsnake.txt"


def _dataset_path() -> Path:
    return Path(__file__).parent / "xss_payloads.json"


def _load_current_dataset() -> Dict:
    with open(_dataset_path(), "r", encoding="utf-8") as f:
        return json.load(f)


def _fetch_text(url: str, timeout: int = 20) -> str:
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    return response.text


def _extract_candidates(text: str) -> List[str]:
    candidates: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Keep payload-like lines only.
        if any(token in line.lower() for token in ["<script", "onerror", "onload", "onclick", "javascript:", "</script>", "alert(", "prompt(", "confirm("]):
            candidates.append(line)

    return candidates


def _lab_safe_filter(payloads: List[str]) -> List[str]:
    safe_payloads: List[str] = []
    blocked_markers = [
        "document.cookie",
        "localstorage",
        "fetch(",
        "xmlhttprequest",
        "new image().src",
        "http://",
        "https://",
        "xss.rocks",
        "grabber",
        "keylogger",
        "eval(",
    ]

    for payload in payloads:
        low = payload.lower()

        # Keep short proof-of-concept strings for authorized lab testing.
        if len(payload) > 150:
            continue
        if any(marker in low for marker in blocked_markers):
            continue
        if not any(tok in low for tok in ["alert(", "prompt(", "confirm(", "<script", "onerror", "onload", "onclick", "javascript:", "</script>"]):
            continue

        safe_payloads.append(payload)

    return safe_payloads


def _categorize(payload: str) -> str:
    low = payload.lower()

    if "</script>" in low or re.search(r"[\"']\s*;\s*alert\(", low) or "${alert(" in low:
        return "script_context"
    if any(token in low for token in ["onerror", "onload", "onclick", "onfocus", "ontoggle", "onstart"]):
        # Distinguish plain event vectors from reflected tag vectors.
        if any(tag in low for tag in ["<a", "<input", "<details", "<video", "<marquee"]):
            return "event"
        return "reflected"
    if low.startswith("javascript:") or low.startswith("\"") or low.startswith("'") or "\"/>" in low:
        return "attribute"
    if any(tag in low for tag in ["<script", "<img", "<svg", "<body"]):
        return "reflected"

    return "reflected"


def _build_balanced_payloads(candidates: List[str], fallback: Dict) -> Dict[str, List[Dict]]:
    buckets = {
        "reflected": [],
        "attribute": [],
        "event": [],
        "script_context": [],
    }

    seen = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)

        technique = _categorize(candidate)
        if len(buckets[technique]) < 5:
            buckets[technique].append(candidate)

    # Backfill from existing dataset to guarantee stable 5-per-technique output.
    for technique, info in fallback["payloads"].items():
        for p in info["payloads"]:
            if len(buckets[technique]) >= 5:
                break
            if p["payload"] not in buckets[technique]:
                buckets[technique].append(p["payload"])

    payloads_struct = {}
    for technique, payload_list in buckets.items():
        base = fallback["payloads"][technique]
        payloads_struct[technique] = {
            "description": base["description"],
            "detection_method": base["detection_method"],
            "payloads": [],
        }

        prefix = {
            "reflected": "XSS-REF",
            "attribute": "XSS-ATT",
            "event": "XSS-EVT",
            "script_context": "XSS-SCR",
        }[technique]

        for idx, payload in enumerate(payload_list[:5], start=1):
            payloads_struct[technique]["payloads"].append(
                {
                    "id": f"{prefix}-{idx:03d}",
                    "payload": payload,
                    "description": "Synchronized from public XSS references",
                    "expected_behavior": "Payload reflection/execution indicator in controlled lab context",
                }
            )

    return payloads_struct


def sync_xss_payloads() -> Tuple[Dict, Dict]:
    """Fetch and compile a refreshed XSS payload dataset.

    Returns:
        A tuple: (new_dataset, sync_summary)
    """
    current = _load_current_dataset()

    fetched_from: List[str] = []
    failed_sources: List[str] = []
    all_candidates: List[str] = []

    try:
        text = _fetch_text(STANDARD_XSS_SOURCE)
        fetched_from.append(STANDARD_XSS_SOURCE)
        all_candidates.extend(_extract_candidates(text))
    except Exception:
        failed_sources.append(STANDARD_XSS_SOURCE)

    filtered = _lab_safe_filter(all_candidates)
    payloads_struct = _build_balanced_payloads(filtered, current)

    new_dataset = {
        "metadata": {
            "version": "1.1",
            "description": current["metadata"].get("description", "XSS payloads for automated vulnerability testing"),
            "total_payloads": 20,
            "techniques": ["reflected", "attribute", "event", "script_context"],
            "source": "Synchronized from FuzzDB xss-rsnake canonical dataset with lab-safe filtering",
            "source_urls": [STANDARD_XSS_SOURCE],
            "fetched_from": fetched_from,
            "failed_sources": failed_sources,
            "curation_notes": "Payloads are normalized and filtered to retain lab-safe proof-of-concept strings from a single standard source.",
        },
        "payloads": payloads_struct,
    }

    summary = {
        "fetched_from": fetched_from,
        "failed_sources": failed_sources,
        "raw_candidates": len(all_candidates),
        "lab_safe_candidates": len(filtered),
    }

    return new_dataset, summary


def write_xss_payloads(dataset: Dict) -> Path:
    path = _dataset_path()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(dataset, f, indent=2)
        f.write("\n")
    return path
