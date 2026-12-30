"""Unit tests for Sigma, Wazuh XML, and Suricata rule validators."""

from pathlib import Path

from dac_pack.models import LintSeverity
from dac_pack.validators import (
    validate_sigma_dir,
    validate_sigma_file,
    validate_suricata_dir,
    validate_suricata_file,
    validate_wazuh_dir,
    validate_wazuh_file,
)

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"


def test_all_repo_sigma_rules_valid() -> None:
    issues, metas = validate_sigma_dir(RULES_DIR / "sigma")
    errors = [i for i in issues if i.severity == LintSeverity.ERROR]
    assert len(metas) == 6
    assert errors == []


def test_all_repo_wazuh_rules_valid() -> None:
    issues, metas = validate_wazuh_dir(RULES_DIR / "wazuh")
    errors = [i for i in issues if i.severity == LintSeverity.ERROR]
    assert len(metas) == 4
    assert errors == []


def test_all_repo_suricata_rules_valid() -> None:
    issues, metas = validate_suricata_dir(RULES_DIR / "suricata")
    errors = [i for i in issues if i.severity == LintSeverity.ERROR]
    assert len(metas) == 4
    assert errors == []


def test_sigma_validator_catches_bad_uuid_and_condition(tmp_path: Path) -> None:
    bad_rule = tmp_path / "bad.yml"
    bad_rule.write_text(
        """
title: Broken Rule
id: not-a-uuid
status: invalid_status
description: Broken test rule
logsource:
  product: windows
detection:
  selection:
    Image|endswith: '.exe'
  condition: selection and undefined_filter
level: super_high
""",
        encoding="utf-8",
    )
    issues, _ = validate_sigma_file(bad_rule)
    messages = " ".join(i.message for i in issues)
    assert "valid UUID" in messages
    assert "Invalid status" in messages
    assert "Invalid level" in messages
    assert "undefined_filter" in messages


def test_wazuh_validator_catches_low_id_and_bad_regex(tmp_path: Path) -> None:
    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text(
        """<group name="test,">
  <rule id="500" level="20">
    <regex>[unclosed</regex>
    <description></description>
  </rule>
</group>""",
        encoding="utf-8",
    )
    issues, _ = validate_wazuh_file(bad_xml)
    messages = " ".join(i.message for i in issues)
    assert ">= 100000" in messages
    assert "0..15" in messages
    assert "Invalid regex" in messages


def test_suricata_validator_catches_missing_sid_and_bad_pcre(tmp_path: Path) -> None:
    bad_suricata = tmp_path / "bad.rules"
    bad_suricata.write_text(
        'alert tcp any any -> any 80 (msg:"Broken"; pcre:"/[unclosed/"; rev:1;)\n',
        encoding="utf-8",
    )
    issues, _ = validate_suricata_file(bad_suricata)
    messages = " ".join(i.message for i in issues)
    assert "Missing required option 'sid'" in messages
    assert "Invalid PCRE" in messages
