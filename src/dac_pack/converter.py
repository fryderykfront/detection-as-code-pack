"""Convert Sigma YAML detection rules to Elasticsearch/Lucene, Splunk SPL, and Wazuh XML."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

import yaml

LEVEL_TO_WAZUH = {
    "informational": 3,
    "low": 5,
    "medium": 8,
    "high": 10,
    "critical": 13,
}


def _escape_lucene(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _format_lucene_clause(field_expr: str, expected: Any) -> str:
    parts = field_expr.split("|")
    field = parts[0]
    mods = parts[1:]
    values = expected if isinstance(expected, list) else [expected]
    joiner = " AND " if "all" in mods else " OR "

    clauses: list[str] = []
    for val in values:
        s = _escape_lucene(str(val))
        if "re" in mods:
            clauses.append(f"{field}:/{val}/")
        elif "contains" in mods:
            clauses.append(f"{field}:*{s}*")
        elif "startswith" in mods:
            clauses.append(f"{field}:{s}*")
        elif "endswith" in mods:
            clauses.append(f"{field}:*{s}")
        else:
            clauses.append(f'{field}:"{s}"')
    return f"({joiner.join(clauses)})" if len(clauses) > 1 else clauses[0]


def _format_splunk_clause(field_expr: str, expected: Any) -> str:
    parts = field_expr.split("|")
    field = parts[0]
    mods = parts[1:]
    values = expected if isinstance(expected, list) else [expected]
    joiner = " AND " if "all" in mods else " OR "

    clauses: list[str] = []
    for val in values:
        s = str(val).replace('"', '\\"')
        if "re" in mods:
            clauses.append(f'match({field}, "{s}")')
        elif "contains" in mods:
            clauses.append(f'{field}="*{s}*"')
        elif "startswith" in mods:
            clauses.append(f'{field}="{s}*"')
        elif "endswith" in mods:
            clauses.append(f'{field}="*{s}"')
        else:
            clauses.append(f'{field}="{s}"')
    return f"({joiner.join(clauses)})" if len(clauses) > 1 else clauses[0]


def _selection_to_query(selection: Any, dialect: str) -> str:
    formatter = _format_lucene_clause if dialect == "lucene" else _format_splunk_clause
    if isinstance(selection, dict):
        parts = [formatter(k, v) for k, v in selection.items()]
        return f"({' AND '.join(parts)})" if len(parts) > 1 else parts[0]
    if isinstance(selection, list):
        parts = [_selection_to_query(item, dialect) for item in selection]
        return f"({' OR '.join(parts)})"
    return ""


def _substitute_condition(condition: str, sel_map: dict[str, str], dialect: str) -> str:
    op_map = {
        "and": "AND",
        "or": "OR",
        "not": "NOT",
    }
    tokens = re.findall(r"\(|\)|[A-Za-z0-9_*]+", condition)
    out: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in op_map:
            out.append(op_map[low])
        elif tok in sel_map:
            out.append(sel_map[tok])
        else:
            out.append(tok)
    query = " ".join(out).replace("( ", "(").replace(" )", ")")
    if dialect == "splunk":
        return f"index=* {query}"
    return query


def sigma_to_lucene(rule: dict[str, Any]) -> str:
    detection = rule.get("detection", {})
    condition = str(detection.get("condition", ""))
    sel_map = {
        k: _selection_to_query(v, "lucene") for k, v in detection.items() if k != "condition"
    }
    return _substitute_condition(condition, sel_map, "lucene")


def sigma_to_splunk(rule: dict[str, Any]) -> str:
    detection = rule.get("detection", {})
    condition = str(detection.get("condition", ""))
    sel_map = {
        k: _selection_to_query(v, "splunk") for k, v in detection.items() if k != "condition"
    }
    return _substitute_condition(condition, sel_map, "splunk")


def sigma_to_wazuh_xml(rule: dict[str, Any], rule_id: int = 110000) -> str:
    title = escape(str(rule.get("title", "Converted Sigma Rule")))
    level = LEVEL_TO_WAZUH.get(str(rule.get("level", "medium")).lower(), 8)
    product = str(rule.get("logsource", {}).get("product", "generic"))
    tags = rule.get("tags") or []
    mitre_ids = [
        t.split(".", 1)[1].upper()
        for t in tags
        if isinstance(t, str) and re.match(r"^attack\.t\d{4}", t, re.IGNORECASE)
    ]

    detection = rule.get("detection", {})
    field_lines: list[str] = []
    for sel_name, sel_val in detection.items():
        if (
            sel_name == "condition"
            or sel_name.startswith("filter")
            or not isinstance(sel_val, dict)
        ):
            continue
        for field_expr, val in sel_val.items():
            field_name = field_expr.split("|")[0]
            vals = val if isinstance(val, list) else [val]
            pattern = "|".join(re.escape(str(v)) for v in vals)
            field_lines.append(f'    <field name="{escape(field_name)}">{escape(pattern)}</field>')

    mitre_block = ""
    if mitre_ids:
        inner = "\n".join(f"      <id>{escape(tid)}</id>" for tid in sorted(set(mitre_ids)))
        mitre_block = f"\n    <mitre>\n{inner}\n    </mitre>"

    fields_block = ("\n" + "\n".join(field_lines)) if field_lines else ""
    return (
        f'<group name="sigma_converted,{escape(product)},">\n'
        f'  <rule id="{rule_id}" level="{level}">{fields_block}\n'
        f"    <description>Sigma: {title}</description>{mitre_block}\n"
        f"  </rule>\n"
        f"</group>\n"
    )


def convert_sigma_directory(
    sigma_dir: Path,
    out_dir: Path,
    target: str = "all",
) -> dict[str, list[Path]]:
    """Convert all Sigma YAML rules in `sigma_dir` into target backend directories."""
    targets = ["lucene", "splunk", "wazuh"] if target == "all" else [target]
    written: dict[str, list[Path]] = {t: [] for t in targets}

    sigma_files = sorted(sigma_dir.glob("*.yml")) + sorted(sigma_dir.glob("*.yaml"))
    for idx, path in enumerate(sigma_files):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(rule, dict):
            continue
        stem = path.stem

        if "lucene" in targets:
            dest = out_dir / "lucene" / f"{stem}.lucene"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(sigma_to_lucene(rule) + "\n", encoding="utf-8")
            written["lucene"].append(dest)

        if "splunk" in targets:
            dest = out_dir / "splunk" / f"{stem}.spl"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(sigma_to_splunk(rule) + "\n", encoding="utf-8")
            written["splunk"].append(dest)

        if "wazuh" in targets:
            dest = out_dir / "wazuh" / f"{stem}.xml"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(sigma_to_wazuh_xml(rule, rule_id=110000 + idx), encoding="utf-8")
            written["wazuh"].append(dest)

    return written
