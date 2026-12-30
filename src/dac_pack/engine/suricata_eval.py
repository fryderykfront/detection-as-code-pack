"""Suricata rule evaluator for synthetic EVE/packet fixtures and real PCAP files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dac_pack.models import PcapAlert
from dac_pack.validators.suricata_validator import (
    HEADER_RE,
    MITRE_TECH_RE,
    parse_suricata_options,
)


@dataclass
class ParsedSuricataRule:
    action: str
    proto: str
    dst_port: str
    sid: str
    msg: str
    mitre_techniques: list[str] = field(default_factory=list)
    contents: list[tuple[str, str, bool]] = field(default_factory=list)  # (buffer, needle, nocase)
    pcres: list[tuple[str, str]] = field(default_factory=list)  # (buffer, pattern)
    threshold_count: int = 1
    threshold_seconds: int = 0


def parse_suricata_rules_file(path: Path) -> list[ParsedSuricataRule]:
    rules: list[ParsedSuricataRule] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = HEADER_RE.match(line)
        if not m:
            continue

        opts = parse_suricata_options(m.group("options"))
        sid = ""
        msg = ""
        mitre: list[str] = []
        contents: list[tuple[str, str, bool]] = []
        pcres: list[tuple[str, str]] = []
        threshold_count = 1
        threshold_seconds = 0
        current_buffer = "payload"

        for k, v in opts:
            if k in {"dns.query", "http.uri", "http.user_agent"}:
                current_buffer = k
            elif k == "msg":
                msg = v.strip('"')
            elif k == "sid":
                sid = v.strip()
            elif k == "metadata":
                mitre = sorted({t.upper() for t in MITRE_TECH_RE.findall(v)})
            elif k == "content":
                contents.append((current_buffer, v.strip('"'), False))
            elif k == "nocase" and contents:
                buf, needle, _ = contents[-1]
                contents[-1] = (buf, needle, True)
            elif k == "pcre":
                stripped = v.strip('"')
                if stripped.startswith("/") and "/" in stripped[1:]:
                    pattern = stripped[1 : stripped.rfind("/")]
                    pcres.append((current_buffer, pattern))
            elif k == "threshold":
                m_cnt = re.search(r"count\s+(\d+)", v)
                m_sec = re.search(r"seconds\s+(\d+)", v)
                if m_cnt:
                    threshold_count = int(m_cnt.group(1))
                if m_sec:
                    threshold_seconds = int(m_sec.group(1))

        rules.append(
            ParsedSuricataRule(
                action=m.group("action").lower(),
                proto=m.group("proto").lower(),
                dst_port=m.group("dst_port"),
                sid=sid,
                msg=msg,
                mitre_techniques=mitre,
                contents=contents,
                pcres=pcres,
                threshold_count=threshold_count,
                threshold_seconds=threshold_seconds,
            )
        )
    return rules


def _match_single_event(rule: ParsedSuricataRule, event: dict[str, Any]) -> bool:
    ev_proto = str(event.get("proto", "")).lower()
    if (
        rule.proto != "ip"
        and ev_proto
        and ev_proto != rule.proto
        and not (rule.proto == "tcp" and ev_proto in {"http", "smb", "ssh"})
    ):
        return False

    if (
        rule.dst_port != "any"
        and rule.dst_port.isdigit()
        and int(event.get("dst_port", -1)) != int(rule.dst_port)
    ):
        return False

    for buf, needle, nocase in rule.contents:
        haystack = str(event.get(buf, event.get("payload", "")))
        if nocase:
            if needle.lower() not in haystack.lower():
                return False
        else:
            if needle not in haystack:
                return False

    for buf, pattern in rule.pcres:
        haystack = str(event.get(buf, event.get("payload", "")))
        if re.search(pattern, haystack) is None:
            return False

    return True


def evaluate_suricata_rule(
    rule: ParsedSuricataRule,
    event_or_sequence: dict[str, Any] | list[dict[str, Any]],
) -> bool:
    """Evaluate a parsed Suricata rule against a single event or burst sequence."""
    events = event_or_sequence if isinstance(event_or_sequence, list) else [event_or_sequence]
    if rule.threshold_count <= 1:
        return any(_match_single_event(rule, ev) for ev in events)

    # Track per source IP for threshold rules
    by_src: dict[str, list[float]] = {}
    for idx, ev in enumerate(events):
        if _match_single_event(rule, ev):
            src = str(ev.get("src_ip", "unknown"))
            ts = float(ev.get("timestamp", idx))
            by_src.setdefault(src, []).append(ts)

    for timestamps in by_src.values():
        if len(timestamps) < rule.threshold_count:
            continue
        if rule.threshold_seconds <= 0:
            return True
        timestamps.sort()
        for i in range(len(timestamps) - rule.threshold_count + 1):
            if timestamps[i + rule.threshold_count - 1] - timestamps[i] <= rule.threshold_seconds:
                return True
    return False


def evaluate_suricata_pcap(rules: list[ParsedSuricataRule], pcap_path: Path) -> list[PcapAlert]:
    """Replay a standard libpcap file against parsed Suricata rules."""
    from dac_pack.pcap_io import read_pcap

    packets = read_pcap(pcap_path)
    extracted_events: list[dict[str, Any]] = []

    for pkt in packets:
        if pkt.proto == "dns" and pkt.dns_query:
            extracted_events.append(
                {
                    "proto": "dns",
                    "src_ip": pkt.src_ip,
                    "dst_ip": pkt.dst_ip,
                    "dst_port": pkt.dst_port,
                    "dns.query": pkt.dns_query,
                    "payload": pkt.dns_query,
                    "timestamp": pkt.timestamp,
                }
            )
        elif pkt.proto == "tcp" and pkt.payload:
            payload = pkt.payload.decode("latin-1", errors="ignore")
            ev: dict[str, Any] = {
                "proto": "tcp",
                "src_ip": pkt.src_ip,
                "dst_ip": pkt.dst_ip,
                "dst_port": pkt.dst_port,
                "payload": payload,
                "timestamp": pkt.timestamp,
            }
            if payload.startswith(("GET ", "POST ", "PUT ", "HEAD ")):
                ev["proto"] = "http"
                first_line = payload.splitlines()[0]
                parts = first_line.split(" ")
                if len(parts) >= 2:
                    ev["http.uri"] = parts[1]
                for hdr in payload.splitlines()[1:]:
                    if hdr.lower().startswith("user-agent:"):
                        ev["http.user_agent"] = hdr.split(":", 1)[1].strip()
            extracted_events.append(ev)

    alerts: list[PcapAlert] = []
    for rule in rules:
        if rule.threshold_count > 1:
            if evaluate_suricata_rule(rule, extracted_events):
                matching = [ev for ev in extracted_events if _match_single_event(rule, ev)]
                sample = matching[0]
                alerts.append(
                    PcapAlert(
                        sid=rule.sid,
                        msg=rule.msg,
                        mitre_techniques=rule.mitre_techniques,
                        src_ip=str(sample.get("src_ip", "")),
                        dst_ip=str(sample.get("dst_ip", "")),
                        dst_port=int(sample.get("dst_port", 0)),
                        summary=f"Threshold triggered ({len(matching)} matching packets)",
                    )
                )
        else:
            for ev in extracted_events:
                if _match_single_event(rule, ev):
                    summary = (
                        ev.get("dns.query") or ev.get("http.uri") or str(ev.get("payload", ""))[:60]
                    )
                    alerts.append(
                        PcapAlert(
                            sid=rule.sid,
                            msg=rule.msg,
                            mitre_techniques=rule.mitre_techniques,
                            src_ip=str(ev.get("src_ip", "")),
                            dst_ip=str(ev.get("dst_ip", "")),
                            dst_port=int(ev.get("dst_port", 0)),
                            summary=str(summary),
                        )
                    )
    return alerts
