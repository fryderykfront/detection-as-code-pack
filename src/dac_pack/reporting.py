"""Markdown and JSON Detection Effectiveness & MITRE ATT&CK Coverage reporting."""

from __future__ import annotations

from pathlib import Path

from dac_pack.models import EvaluationReport, PcapAlert, RuleEvalMetrics


def build_evaluation_report(
    per_rule: list[RuleEvalMetrics],
    pcap_alerts: list[PcapAlert] | None = None,
) -> EvaluationReport:
    total_tp = sum(r.tp for r in per_rule)
    total_fp = sum(r.fp for r in per_rule)
    total_tn = sum(r.tn for r in per_rule)
    total_fn = sum(r.fn for r in per_rule)

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    fpr = total_fp / (total_fp + total_tn) if (total_fp + total_tn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    mitre_coverage: dict[str, list[str]] = {}
    for r in per_rule:
        for tech in r.mitre_techniques:
            mitre_coverage.setdefault(tech, []).append(f"[{r.rule_format.value}] {r.title}")

    rules_passed = sum(1 for r in per_rule if r.passed)
    return EvaluationReport(
        total_rules=len(per_rule),
        rules_passed=rules_passed,
        rules_failed=len(per_rule) - rules_passed,
        total_tp=total_tp,
        total_fp=total_fp,
        total_tn=total_tn,
        total_fn=total_fn,
        overall_precision=round(precision, 4),
        overall_recall=round(recall, 4),
        overall_fpr=round(fpr, 4),
        overall_f1=round(f1, 4),
        mitre_coverage=dict(sorted(mitre_coverage.items())),
        per_rule=per_rule,
        pcap_alerts=pcap_alerts or [],
    )


def render_markdown_report(report: EvaluationReport) -> str:
    lines: list[str] = [
        "# Detection-as-Code Evaluation Report",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Total Rules Tested | **{report.total_rules}** "
        f"({report.rules_passed} passed, {report.rules_failed} failed) |",
        f"| True Positives (TP) | **{report.total_tp}** |",
        f"| True Negatives (TN) | **{report.total_tn}** |",
        f"| False Positives (FP) | **{report.total_fp}** |",
        f"| False Negatives (FN) | **{report.total_fn}** |",
        f"| Overall Precision | **{report.overall_precision:.2%}** |",
        f"| Overall Recall | **{report.overall_recall:.2%}** |",
        f"| Overall False Positive Rate (FPR) | **{report.overall_fpr:.2%}** |",
        f"| Overall F1 Score | **{report.overall_f1:.2%}** |",
        f"| MITRE ATT&CK Techniques Covered | **{len(report.mitre_coverage)}** |",
        "",
        "## Per-Rule TP/FP Regression Matrix",
        "",
        "| Format | Rule ID | Title | MITRE | TP | TN | FP | FN | Precision | Recall | Status |",
        "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for r in report.per_rule:
        status = "PASS" if r.passed else "FAIL"
        mitre_str = ", ".join(r.mitre_techniques) or "-"
        lines.append(
            f"| `{r.rule_format.value}` | `{r.rule_id}` | {r.title} | {mitre_str} "
            f"| {r.tp} | {r.tn} | {r.fp} | {r.fn} "
            f"| {r.precision:.0%} | {r.recall:.0%} | **{status}** |"
        )

    lines.extend(
        [
            "",
            "## MITRE ATT&CK Coverage Matrix",
            "",
            "| Technique | Covering Rules |",
            "| :--- | :--- |",
        ]
    )
    for tech, rules in report.mitre_coverage.items():
        lines.append(f"| `{tech}` | {'; '.join(rules)} |")

    if report.pcap_alerts:
        lines.extend(
            [
                "",
                "## PCAP Replay Alerts (Suricata Rules)",
                "",
                "| SID | Message | MITRE | Flow | Evidence |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for alert in report.pcap_alerts:
            mitre_str = ", ".join(alert.mitre_techniques) or "-"
            flow = f"`{alert.src_ip}` -> `{alert.dst_ip}:{alert.dst_port}`"
            lines.append(
                f"| `{alert.sid}` | {alert.msg} | {mitre_str} | {flow} | `{alert.summary}` |"
            )

    lines.append("")
    return "\n".join(lines)


def write_reports(
    report: EvaluationReport,
    json_out: Path | None = None,
    md_out: Path | None = None,
) -> None:
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_markdown_report(report), encoding="utf-8")
