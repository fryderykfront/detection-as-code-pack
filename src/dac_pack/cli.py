"""Typer CLI for Detection-as-Code Pack (`dac lint`, `dac convert`, `dac test`)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Annotated

import typer
import yaml
from rich.console import Console
from rich.table import Table

from dac_pack.converter import convert_sigma_directory
from dac_pack.engine.sigma_eval import evaluate_sigma_rule
from dac_pack.engine.suricata_eval import (
    evaluate_suricata_pcap,
    evaluate_suricata_rule,
    parse_suricata_rules_file,
)
from dac_pack.engine.wazuh_eval import evaluate_wazuh_rule
from dac_pack.models import LintSeverity, PcapAlert, RuleEvalMetrics, RuleFormat
from dac_pack.reporting import build_evaluation_report, write_reports
from dac_pack.validators import (
    validate_sigma_dir,
    validate_suricata_dir,
    validate_wazuh_dir,
)

app = typer.Typer(
    name="dac",
    help="Detection-as-Code CLI: lint, convert, and TP/FP-test Sigma, Wazuh, and Suricata rules.",
    no_args_is_help=True,
)
console = Console()


def _load_fixture_cases(path: Path) -> list[dict]:
    cases: list[dict] = []
    if not path.exists():
        return cases
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            cases.append(json.loads(stripped))
    return cases


@app.command()
def lint(
    rules_dir: Annotated[
        Path, typer.Argument(help="Root rules directory containing sigma/, wazuh/, suricata/.")
    ],
    strict: Annotated[bool, typer.Option("--strict", help="Treat warnings as errors.")] = False,
) -> None:
    """Validate Sigma, Wazuh XML, and Suricata rules for syntax, IDs, regexes, and MITRE tags."""
    sigma_issues, sigma_metas = validate_sigma_dir(rules_dir / "sigma")
    wazuh_issues, wazuh_metas = validate_wazuh_dir(rules_dir / "wazuh")
    suricata_issues, suricata_metas = validate_suricata_dir(rules_dir / "suricata")

    all_issues = sigma_issues + wazuh_issues + suricata_issues
    all_metas = sigma_metas + wazuh_metas + suricata_metas

    table = Table(title=f"Detection Rules Inventory ({len(all_metas)} rules)")
    table.add_column("Format", style="cyan")
    table.add_column("Rule ID", style="magenta")
    table.add_column("Title")
    table.add_column("Level", style="yellow")
    table.add_column("MITRE ATT&CK", style="green")

    for meta in all_metas:
        table.add_row(
            meta.rule_format.value,
            meta.rule_id,
            meta.title,
            meta.level,
            ", ".join(meta.mitre_techniques) or "-",
        )
    console.print(table)

    errors = [i for i in all_issues if i.severity == LintSeverity.ERROR]
    warnings = [i for i in all_issues if i.severity == LintSeverity.WARNING]

    for issue in all_issues:
        color = "red" if issue.severity == LintSeverity.ERROR else "yellow"
        sev = issue.severity.value.upper()
        console.print(f"[{color}][{sev}][/{color}] {issue.rule_path}: {issue.message}")

    console.print(
        f"\nLint summary: [bold]{len(all_metas)}[/bold] rules checked, "
        f"[red]{len(errors)} errors[/red], [yellow]{len(warnings)} warnings[/yellow]."
    )
    if errors or (strict and warnings):
        raise typer.Exit(code=1)


@app.command()
def convert(
    sigma_dir: Annotated[Path, typer.Argument(help="Directory containing Sigma YAML rules.")],
    target: Annotated[
        str, typer.Option("--target", "-t", help="Target backend: lucene, splunk, wazuh, or all.")
    ] = "all",
    out_dir: Annotated[
        Path, typer.Option("--out-dir", "-o", help="Output directory for converted rules.")
    ] = Path("converted"),
) -> None:
    """Convert Sigma YAML rules into Elasticsearch/Lucene, Splunk SPL, and Wazuh XML."""
    valid_targets = {"lucene", "splunk", "wazuh", "all"}
    if target not in valid_targets:
        console.print(f"[red]Invalid target '{target}'. Choose from {sorted(valid_targets)}.[/red]")
        raise typer.Exit(code=1)

    written = convert_sigma_directory(sigma_dir, out_dir, target=target)
    for backend, paths in written.items():
        console.print(
            f"[green]Converted {len(paths)} Sigma rules -> {backend}[/green] ({out_dir / backend})"
        )


@app.command()
def test(
    rules_dir: Annotated[
        Path, typer.Argument(help="Root rules directory containing sigma/, wazuh/, suricata/.")
    ],
    fixtures_dir: Annotated[
        Path,
        typer.Argument(help="Root fixtures/logs directory containing sigma/, wazuh/, suricata/."),
    ],
    pcap: Annotated[
        Path | None,
        typer.Option("--pcap", help="Optional PCAP file to replay against Suricata rules."),
    ] = None,
    json_out: Annotated[
        Path | None, typer.Option("--json-out", help="Write evaluation report JSON.")
    ] = None,
    md_out: Annotated[
        Path | None, typer.Option("--md-out", help="Write Markdown Detection Effectiveness Report.")
    ] = None,
) -> None:
    """Run TP/FP regression tests across all Sigma, Wazuh, and Suricata rules."""
    per_rule: list[RuleEvalMetrics] = []

    # 1. Sigma rules
    _, sigma_metas = validate_sigma_dir(rules_dir / "sigma")
    for meta in sigma_metas:
        rule_path = Path(meta.path)
        rule_dict = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
        fixture_path = fixtures_dir / "sigma" / f"{rule_path.stem}.jsonl"
        cases = _load_fixture_cases(fixture_path)

        metrics = RuleEvalMetrics(
            rule_id=meta.rule_id,
            title=meta.title,
            rule_format=RuleFormat.SIGMA,
            mitre_techniques=meta.mitre_techniques,
        )
        for case in cases:
            expected = bool(case["expected_match"])
            actual = evaluate_sigma_rule(rule_dict, case["event"])
            _record_outcome(metrics, case.get("name", "unnamed"), expected, actual)
        per_rule.append(metrics)

    # 2. Wazuh XML rules
    _, wazuh_metas = validate_wazuh_dir(rules_dir / "wazuh")
    for meta in wazuh_metas:
        rule_path = Path(meta.path)
        root = ET.parse(rule_path).getroot()
        rule_el = next(
            (el for el in root.findall("rule") if el.attrib.get("id") == meta.rule_id), None
        )
        if rule_el is None:
            continue
        fixture_path = fixtures_dir / "wazuh" / f"{rule_path.stem}.jsonl"
        cases = _load_fixture_cases(fixture_path)

        metrics = RuleEvalMetrics(
            rule_id=meta.rule_id,
            title=meta.title,
            rule_format=RuleFormat.WAZUH,
            mitre_techniques=meta.mitre_techniques,
        )
        for case in cases:
            expected = bool(case["expected_match"])
            payload = case.get("events", case.get("event"))
            actual = evaluate_wazuh_rule(rule_el, payload)
            _record_outcome(metrics, case.get("name", "unnamed"), expected, actual)
        per_rule.append(metrics)

    # 3. Suricata rules
    all_suricata_parsed = []
    for s_path in sorted((rules_dir / "suricata").glob("*.rules")):
        parsed_rules = parse_suricata_rules_file(s_path)
        all_suricata_parsed.extend(parsed_rules)
        fixture_path = fixtures_dir / "suricata" / f"{s_path.stem}.jsonl"
        cases = _load_fixture_cases(fixture_path)
        for p_rule in parsed_rules:
            metrics = RuleEvalMetrics(
                rule_id=f"sid:{p_rule.sid}",
                title=p_rule.msg,
                rule_format=RuleFormat.SURICATA,
                mitre_techniques=p_rule.mitre_techniques,
            )
            for case in cases:
                expected = bool(case["expected_match"])
                payload = case.get("events", case.get("event"))
                actual = evaluate_suricata_rule(p_rule, payload)
                _record_outcome(metrics, case.get("name", "unnamed"), expected, actual)
            per_rule.append(metrics)

    # Optional PCAP replay
    pcap_alerts: list[PcapAlert] = []
    if pcap is not None and pcap.exists():
        pcap_alerts = evaluate_suricata_pcap(all_suricata_parsed, pcap)

    report = build_evaluation_report(per_rule, pcap_alerts=pcap_alerts)
    write_reports(report, json_out=json_out, md_out=md_out)

    table = Table(title="TP/FP Detection Regression Results")
    table.add_column("Format", style="cyan")
    table.add_column("Rule", style="white")
    table.add_column("TP", justify="right", style="green")
    table.add_column("TN", justify="right", style="green")
    table.add_column("FP", justify="right", style="red")
    table.add_column("FN", justify="right", style="red")
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("Status", justify="center")

    for r in report.per_rule:
        status = "[bold green]PASS[/bold green]" if r.passed else "[bold red]FAIL[/bold red]"
        table.add_row(
            r.rule_format.value,
            r.title,
            str(r.tp),
            str(r.tn),
            str(r.fp),
            str(r.fn),
            f"{r.precision:.0%}",
            f"{r.recall:.0%}",
            status,
        )
    console.print(table)

    console.print(
        f"\nOverall: [bold]{report.rules_passed}/{report.total_rules}[/bold] rules passed | "
        f"Precision: [bold]{report.overall_precision:.2%}[/bold] | "
        f"Recall: [bold]{report.overall_recall:.2%}[/bold] | "
        f"FPR: [bold]{report.overall_fpr:.2%}[/bold] | "
        f"MITRE techniques: [bold]{len(report.mitre_coverage)}[/bold]"
    )
    if pcap_alerts:
        console.print(
            f"PCAP replay triggered [bold cyan]{len(pcap_alerts)}[/bold cyan] Suricata alerts."
        )

    if report.rules_failed > 0:
        for r in report.per_rule:
            for fc in r.failed_cases:
                console.print(f"[red]FAILED[/red] {r.rule_id} ({r.title}): {fc}")
        raise typer.Exit(code=1)


def _record_outcome(metrics: RuleEvalMetrics, case_name: str, expected: bool, actual: bool) -> None:
    if expected and actual:
        metrics.tp += 1
    elif not expected and not actual:
        metrics.tn += 1
    elif not expected and actual:
        metrics.fp += 1
        metrics.failed_cases.append(f"False Positive on '{case_name}'")
    else:
        metrics.fn += 1
        metrics.failed_cases.append(f"False Negative on '{case_name}'")
