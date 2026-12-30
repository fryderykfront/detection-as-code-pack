"""Suricata .rules syntax, SID uniqueness, PCRE, and MITRE metadata validator."""

from __future__ import annotations

import re
from pathlib import Path

from dac_pack.models import LintIssue, LintSeverity, RuleFormat, RuleMetadata

VALID_ACTIONS = {"alert", "pass", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}
VALID_PROTOS = {
    "tcp",
    "udp",
    "icmp",
    "ip",
    "http",
    "dns",
    "tls",
    "smb",
    "ssh",
    "ftp",
    "smtp",
    "dhcp",
}
HEADER_RE = re.compile(
    r"^(?P<action>\w+)\s+(?P<proto>\w+)\s+(?P<src_ip>\S+)\s+(?P<src_port>\S+)\s+"
    r"(?P<dir>->|<>)\s+(?P<dst_ip>\S+)\s+(?P<dst_port>\S+)\s*\((?P<options>.+)\)\s*$"
)
OPTION_RE = re.compile(r"([a-zA-Z0-9_.-]+)(?:\s*:\s*([^;]+))?;")
MITRE_TECH_RE = re.compile(r"mitre_technique\s+(T\d{4}(?:\.\d{3})?)", re.IGNORECASE)
MITRE_TACTIC_RE = re.compile(r"mitre_tactic\s+([a-z_]+)", re.IGNORECASE)


def parse_suricata_options(options_str: str) -> list[tuple[str, str]]:
    return [(k.strip(), (v or "").strip()) for k, v in OPTION_RE.findall(options_str)]


def validate_suricata_file(path: Path) -> tuple[list[LintIssue], list[RuleMetadata]]:
    issues: list[LintIssue] = []
    metas: list[RuleMetadata] = []
    path_str = str(path)

    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        m = HEADER_RE.match(line)
        if not m:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SURICATA,
                    severity=LintSeverity.ERROR,
                    message=f"Line {lineno}: Invalid Suricata rule header/option syntax.",
                )
            )
            continue

        action = m.group("action").lower()
        proto = m.group("proto").lower()
        if action not in VALID_ACTIONS:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SURICATA,
                    severity=LintSeverity.ERROR,
                    message=f"Line {lineno}: Unsupported action '{action}'.",
                )
            )
        if proto not in VALID_PROTOS:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SURICATA,
                    severity=LintSeverity.ERROR,
                    message=f"Line {lineno}: Unsupported protocol '{proto}'.",
                )
            )

        opts = parse_suricata_options(m.group("options"))
        opt_map: dict[str, list[str]] = {}
        for k, v in opts:
            opt_map.setdefault(k, []).append(v)

        for required_opt in ("msg", "sid", "rev"):
            if required_opt not in opt_map:
                issues.append(
                    LintIssue(
                        rule_path=path_str,
                        rule_format=RuleFormat.SURICATA,
                        severity=LintSeverity.ERROR,
                        message=f"Line {lineno}: Missing required option '{required_opt}'.",
                    )
                )

        sid_val = opt_map.get("sid", [""])[0]
        if sid_val and (not sid_val.isdigit() or int(sid_val) <= 0):
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SURICATA,
                    severity=LintSeverity.ERROR,
                    message=f"Line {lineno}: Invalid sid '{sid_val}'.",
                )
            )

        for pcre_raw in opt_map.get("pcre", []):
            stripped = pcre_raw.strip('"')
            if stripped.startswith("/") and "/" in stripped[1:]:
                last_slash = stripped.rfind("/")
                pattern = stripped[1:last_slash]
                try:
                    re.compile(pattern)
                except re.error as exc:
                    issues.append(
                        LintIssue(
                            rule_path=path_str,
                            rule_format=RuleFormat.SURICATA,
                            severity=LintSeverity.ERROR,
                            message=f"Line {lineno}: Invalid PCRE '{pattern}': {exc}",
                        )
                    )
            else:
                issues.append(
                    LintIssue(
                        rule_path=path_str,
                        rule_format=RuleFormat.SURICATA,
                        severity=LintSeverity.ERROR,
                        message=f"Line {lineno}: Malformed PCRE delimiters in '{pcre_raw}'.",
                    )
                )

        msg = opt_map.get("msg", [path.stem])[0].strip('"')
        meta_str = " ".join(opt_map.get("metadata", []))
        techniques = sorted({t.upper() for t in MITRE_TECH_RE.findall(meta_str)})
        tactics = sorted({t.lower() for t in MITRE_TACTIC_RE.findall(meta_str)})
        if not techniques:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SURICATA,
                    severity=LintSeverity.WARNING,
                    message=f"Line {lineno}: Missing mitre_technique in metadata option.",
                )
            )

        metas.append(
            RuleMetadata(
                rule_id=f"sid:{sid_val}" if sid_val else f"{path.stem}:{lineno}",
                title=msg,
                rule_format=RuleFormat.SURICATA,
                path=path_str,
                level="high",
                mitre_techniques=techniques,
                mitre_tactics=tactics,
            )
        )

    return issues, metas


def validate_suricata_dir(directory: Path) -> tuple[list[LintIssue], list[RuleMetadata]]:
    all_issues: list[LintIssue] = []
    all_metas: list[RuleMetadata] = []
    seen_sids: dict[str, str] = {}

    if not directory.exists():
        return all_issues, all_metas

    for path in sorted(directory.glob("*.rules")):
        issues, metas = validate_suricata_file(path)
        all_issues.extend(issues)
        for meta in metas:
            if meta.rule_id in seen_sids:
                all_issues.append(
                    LintIssue(
                        rule_path=str(path),
                        rule_format=RuleFormat.SURICATA,
                        severity=LintSeverity.ERROR,
                        message=(
                            f"Duplicate Suricata {meta.rule_id} "
                            f"(already in {seen_sids[meta.rule_id]})."
                        ),
                    )
                )
            else:
                seen_sids[meta.rule_id] = str(path)
            all_metas.append(meta)

    return all_issues, all_metas
