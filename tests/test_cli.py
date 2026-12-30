"""End-to-end CLI tests for `dac lint`, `dac convert`, and `dac test`."""

import json
from pathlib import Path

from typer.testing import CliRunner

from dac_pack.cli import app

ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_cli_lint_passes_strict() -> None:
    result = runner.invoke(app, ["lint", str(ROOT / "rules"), "--strict"])
    assert result.exit_code == 0, result.output
    assert "14 rules checked" in result.output


def test_cli_convert_command(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["convert", str(ROOT / "rules" / "sigma"), "--target", "all", "--out-dir", str(tmp_path)],
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "lucene").exists()
    assert (tmp_path / "splunk").exists()
    assert (tmp_path / "wazuh").exists()


def test_cli_test_all_14_rules_pass(tmp_path: Path) -> None:
    json_out = tmp_path / "eval.json"
    md_out = tmp_path / "eval.md"
    result = runner.invoke(
        app,
        [
            "test",
            str(ROOT / "rules"),
            str(ROOT / "fixtures" / "logs"),
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["total_rules"] == 14
    assert data["rules_passed"] == 14
    assert data["total_fp"] == 0
    assert data["total_fn"] == 0
    assert md_out.exists()
    assert "MITRE ATT&CK Coverage Matrix" in md_out.read_text(encoding="utf-8")
