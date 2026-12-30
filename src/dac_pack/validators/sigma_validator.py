"""Sigma YAML schema, MITRE tag, regex, and condition validator."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

import yaml

from dac_pack.models import LintIssue, LintSeverity, RuleFormat, RuleMetadata

REQUIRED_FIELDS = ("title", "id", "status", "description", "logsource", "detection", "level")
VALID_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
CONDITION_KEYWORDS = {"and", "or", "not", "of", "all", "them", "1"}
MITRE_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
MITRE_TACTIC_RE = re.compile(r"^attack\.([a-z_]+)$")


def _extract_mitre(tags: list[str]) -> tuple[list[str], list[str]]:
    techniques: list[str] = []
    tactics: list[str] = []
    for tag in tags:
        if not isinstance(tag, str):
            continue
        m_tech = MITRE_TECHNIQUE_RE.match(tag)
        if m_tech:
            techniques.append(m_tech.group(1).upper())
        else:
            m_tac = MITRE_TACTIC_RE.match(tag)
            if m_tac:
                tactics.append(m_tac.group(1))
    return sorted(set(techniques)), sorted(set(tactics))


def validate_sigma_file(path: Path) -> tuple[list[LintIssue], RuleMetadata | None]:
    issues: list[LintIssue] = []
    path_str = str(path)

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.SIGMA,
                severity=LintSeverity.ERROR,
                message=f"Failed to parse YAML: {exc}",
            )
        )
        return issues, None

    if not isinstance(raw, dict):
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.SIGMA,
                severity=LintSeverity.ERROR,
                message="Sigma rule must be a YAML mapping.",
            )
        )
        return issues, None

    for field in REQUIRED_FIELDS:
        if field not in raw or raw[field] is None:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SIGMA,
                    severity=LintSeverity.ERROR,
                    message=f"Missing required field '{field}'.",
                )
            )

    rule_id = str(raw.get("id", ""))
    if rule_id:
        try:
            uuid.UUID(rule_id)
        except ValueError:
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SIGMA,
                    severity=LintSeverity.ERROR,
                    message=f"Field 'id' must be a valid UUID, got '{rule_id}'.",
                )
            )

    status = raw.get("status")
    if status and status not in VALID_STATUSES:
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.SIGMA,
                severity=LintSeverity.ERROR,
                message=f"Invalid status '{status}'. Expected one of {sorted(VALID_STATUSES)}.",
            )
        )

    level = raw.get("level")
    if level and level not in VALID_LEVELS:
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.SIGMA,
                severity=LintSeverity.ERROR,
                message=f"Invalid level '{level}'. Expected one of {sorted(VALID_LEVELS)}.",
            )
        )

    detection: Any = raw.get("detection")
    if isinstance(detection, dict):
        condition = detection.get("condition")
        if not isinstance(condition, str) or not condition.strip():
            issues.append(
                LintIssue(
                    rule_path=path_str,
                    rule_format=RuleFormat.SIGMA,
                    severity=LintSeverity.ERROR,
                    message="Detection block must define a non-empty string 'condition'.",
                )
            )
        else:
            defined_keys = {k for k in detection if k != "condition"}
            tokens = re.findall(r"[A-Za-z0-9_*]+", condition)
            for tok in tokens:
                low = tok.lower()
                if low in CONDITION_KEYWORDS or tok.isdigit():
                    continue
                if "*" in tok:
                    prefix = tok.replace("*", "")
                    if not any(k.startswith(prefix) for k in defined_keys):
                        issues.append(
                            LintIssue(
                                rule_path=path_str,
                                rule_format=RuleFormat.SIGMA,
                                severity=LintSeverity.ERROR,
                                message=f"Wildcard '{tok}' in condition matches no detection key.",
                            )
                        )
                elif tok not in defined_keys:
                    issues.append(
                        LintIssue(
                            rule_path=path_str,
                            rule_format=RuleFormat.SIGMA,
                            severity=LintSeverity.ERROR,
                            message=f"Condition references undefined selection '{tok}'.",
                        )
                    )

        # Validate regex modifiers inside detection blocks
        for sel_name, sel_val in detection.items():
            if sel_name == "condition" or not isinstance(sel_val, dict):
                continue
            for field_expr, pattern_val in sel_val.items():
                parts = str(field_expr).split("|")
                if "re" in parts[1:]:
                    patterns = pattern_val if isinstance(pattern_val, list) else [pattern_val]
                    for pat in patterns:
                        try:
                            re.compile(str(pat))
                        except re.error as exc:
                            issues.append(
                                LintIssue(
                                    rule_path=path_str,
                                    rule_format=RuleFormat.SIGMA,
                                    severity=LintSeverity.ERROR,
                                    message=f"Invalid regex in '{sel_name}.{field_expr}': {exc}",
                                )
                            )

    tags = raw.get("tags") or []
    techniques, tactics = _extract_mitre(tags if isinstance(tags, list) else [])
    if not techniques:
        issues.append(
            LintIssue(
                rule_path=path_str,
                rule_format=RuleFormat.SIGMA,
                severity=LintSeverity.WARNING,
                message="No MITRE ATT&CK technique tag (e.g. attack.t1059.001) found.",
            )
        )

    metadata = RuleMetadata(
        rule_id=rule_id or path.stem,
        title=str(raw.get("title", path.stem)),
        rule_format=RuleFormat.SIGMA,
        path=path_str,
        level=str(level or "medium"),
        mitre_techniques=techniques,
        mitre_tactics=tactics,
    )
    return issues, metadata


def validate_sigma_dir(directory: Path) -> tuple[list[LintIssue], list[RuleMetadata]]:
    all_issues: list[LintIssue] = []
    metas: list[RuleMetadata] = []
    seen_ids: dict[str, str] = {}

    if not directory.exists():
        return all_issues, metas

    for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
        issues, meta = validate_sigma_file(path)
        all_issues.extend(issues)
        if meta:
            if meta.rule_id in seen_ids:
                all_issues.append(
                    LintIssue(
                        rule_path=str(path),
                        rule_format=RuleFormat.SIGMA,
                        severity=LintSeverity.ERROR,
                        message=(
                            f"Duplicate Sigma UUID '{meta.rule_id}' "
                            f"(already in {seen_ids[meta.rule_id]})."
                        ),
                    )
                )
            else:
                seen_ids[meta.rule_id] = str(path)
            metas.append(meta)

    return all_issues, metas
