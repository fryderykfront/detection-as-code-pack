"""Wazuh XML rule evaluator supporting single-event and frequency/timeframe correlation."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any


def _get_nested(event: dict[str, Any], dotted_key: str) -> Any:
    if dotted_key in event:
        return event[dotted_key]
    current: Any = event
    for part in dotted_key.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _event_matches_rule_body(rule_el: ET.Element, event: dict[str, Any]) -> bool:
    decoded_el = rule_el.find("decoded_as")
    if (
        decoded_el is not None
        and decoded_el.text
        and str(event.get("decoder", "")).lower() != decoded_el.text.strip().lower()
    ):
        return False

    if_sid_el = rule_el.find("if_matched_sid")
    if (
        if_sid_el is not None
        and if_sid_el.text
        and str(event.get("matched_sid", "")) != if_sid_el.text.strip()
    ):
        return False

    raw_log = str(event.get("full_log", ""))
    for regex_el in rule_el.findall("regex"):
        pat = (regex_el.text or "").strip()
        if pat and re.search(pat, raw_log) is None:
            return False

    for match_el in rule_el.findall("match"):
        needle = (match_el.text or "").strip()
        if needle and needle.lower() not in raw_log.lower():
            return False

    for field_el in rule_el.findall("field"):
        field_name = field_el.attrib.get("name", "")
        pat = (field_el.text or "").strip()
        val = _get_nested(event, field_name)
        if val is None or re.search(pat, str(val)) is None:
            return False

    return True


def evaluate_wazuh_rule(
    rule_el: ET.Element, event_or_sequence: dict[str, Any] | list[dict[str, Any]]
) -> bool:
    """Evaluate a Wazuh <rule> element against a single event or a sequence of events."""
    frequency = int(rule_el.attrib.get("frequency", "1"))
    timeframe = int(rule_el.attrib.get("timeframe", "0"))

    events = event_or_sequence if isinstance(event_or_sequence, list) else [event_or_sequence]
    if frequency <= 1:
        return any(_event_matches_rule_body(rule_el, ev) for ev in events)

    matched_timestamps: list[float] = []
    for idx, ev in enumerate(events):
        if _event_matches_rule_body(rule_el, ev):
            ts = float(ev.get("timestamp", idx))
            matched_timestamps.append(ts)

    if len(matched_timestamps) < frequency:
        return False
    if timeframe <= 0:
        return True

    matched_timestamps.sort()
    for i in range(len(matched_timestamps) - frequency + 1):
        if matched_timestamps[i + frequency - 1] - matched_timestamps[i] <= timeframe:
            return True
    return False
