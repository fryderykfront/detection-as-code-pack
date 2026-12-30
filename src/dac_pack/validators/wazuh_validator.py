"""Wazuh XML custom rule validator."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from dac_pack.models import LintIssue, LintSeverity, RuleFormat, RuleMetadata


def _level_to_severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 9:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def validate_wazuh_file(path: Path) -> tuple[list[LintIssue], list[RuleMetadata]]:
    issues: list[LintIssue] = []
    metas: list[RuleMetadata] = []
    path_str = str(path)

    try:
        tree = ET.parse(path)
        root = tree.getroot()
    except ET.ParseError as exc:
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.WAZUH,
                severity=LintSeverity.ERROR,
                message=f"Invalid XML syntax: {exc}",
            )
        )
        return issues, metas

    if root.tag != "group":
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.WAZUH,
                severity=LintSeverity.ERROR,
                message=f"Root element must be <group>, got <{root.tag}>.",
            )
        )
        return issues, metas

    rules = root.findall("rule")
    if not rules:
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.WAZUH,
                severity=LintSeverity.ERROR,
                message="No <rule> elements found inside <group>.",
            )
        )
        return issues, metas

    for rule in rules:
        rule_id_raw = rule.attrib.get("id", "")
        level_raw = rule.attrib.get("level", "")

        try:
            rule_id = int(rule_id_raw)
            if rule_id < 100000:
                issues.append(
                    LintIssue(
                        rule_path=path_str,
                        rule_format=RuleFormat.WAZUH,
                        severity=LintSeverity.ERROR,
                        message=f"Custom Wazuh rule id must be >= 100000, got {rule_id}.",
                    )
                )
        except ValueError:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.WAZUH,
                    severity=LintSeverity.ERROR,
                    message=f"Invalid Wazuh rule id '{rule_id_raw}'.",
                )
            )
            rule_id = -1

        try:
            level = int(level_raw)
            if not (0 <= level <= 15):
                issues.append(
                    LintIssue(
                        rule_path=path_str,
                        rule_format=RuleFormat.WAZUH,
                        severity=LintSeverity.ERROR,
                        message=f"Wazuh rule level must be 0..15, got {level}.",
                    )
                )
        except ValueError:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.WAZUH,
                    severity=LintSeverity.ERROR,
                    message=f"Invalid Wazuh rule level '{level_raw}'.",
                )
            )
            level = 5

        desc_el = rule.find("description")
        desc = (desc_el.text or "").strip() if desc_el is not None else ""
        if not desc:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.WAZUH,
                    severity=LintSeverity.ERROR,
                    message=f"Rule {rule_id_raw} is missing a non-empty <description>.",
                )
            )

        # Validate regex & field patterns
        for tag_name in ("regex", "field"):
            for elem in rule.findall(tag_name):
                pat = (elem.text or "").strip()
                if pat:
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        issues.append(
                            LintIssue(
                                rule_path=path_str,
                                rule_format=RuleFormat.WAZUH,
                                severity=LintSeverity.ERROR,
                                message=(
                                    f"Invalid regex in <{tag_name}> "
                                    f"for rule {rule_id_raw}: {exc}"
                                ),
                            )
                        )

        mitre_ids = [
            (m.text or "").strip().upper()
            for m in rule.findall("./mitre/id")
            if (m.text or "").strip()
        ]
        if not mitre_ids:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.WAZUH,
                    severity=LintSeverity.WARNING,
                    message=f"Rule {rule_id_raw} has no <mitre><id> mapping.",
                )
            )

        metas.append(
            RuleMetadata(
                rule_id=str(rule_id_raw or path.stem),
                title=desc or path.stem,
                rule_format=RuleFormat.WAZUH,
                path=path_str,
                level=_level_to_severity(level),
                mitre_techniques=sorted(set(mitre_ids)),
            )
        )

    return issues, metas


def validate_wazuh_dir(directory: Path) -> tuple[list[LintIssue], list[RuleMetadata]]:
    all_issues: list[LintIssue] = []
    all_metas: list[RuleMetadata] = []
    seen_ids: dict[str, str] = {}

    if not directory.exists():
        return all_issues, all_metas

    for path in sorted(directory.glob("*.xml")):
        issues, metas = validate_wazuh_file(path)
        all_issues.extend(issues)
        for meta in metas:
            if meta.rule_id in seen_ids:
                all_issues.append(
                    LintIssue(
                        rule_path=str(path),
                        rule_format=RuleFormat.WAZUH,
                        severity=LintSeverity.ERROR,
                        message=(
                            f"Duplicate Wazuh rule id '{meta.rule_id}' "
                            f"(already in {seen_ids[meta.rule_id]})."
                        ),
                    )
                )
            else:
                seen_ids[meta.rule_id] = str(path)
            all_metas.append(meta)

    return all_issues, all_metas
