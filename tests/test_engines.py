"""Unit tests for Sigma, Wazuh, Suricata, and PCAP evaluation engines."""

from pathlib import Path

import yaml

from dac_pack.engine.sigma_eval import evaluate_sigma_rule
from dac_pack.engine.suricata_eval import evaluate_suricata_pcap, parse_suricata_rules_file
from scripts.generate_fixtures import generate_attack_suite_pcap

ROOT = Path(__file__).resolve().parent.parent


def test_sigma_condition_quantifiers_and_modifiers() -> None:
    rule = {
        "detection": {
            "selection_a": {"Image|endswith": "\\cmd.exe"},
            "selection_b": {"CommandLine|contains|all": ["whoami", "/priv"]},
            "filter_ok": {"User": "SYSTEM"},
            "condition": "all of selection_* and not filter_ok",
        }
    }
    assert evaluate_sigma_rule(
        rule,
        {
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd /c whoami /priv",
            "User": "jdoe",
        },
    )
    assert not evaluate_sigma_rule(
        rule,
        {
            "Image": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "cmd /c whoami /priv",
            "User": "SYSTEM",
        },
    )


def test_sigma_dns_tunneling_regex_rule() -> None:
    rule_path = ROOT / "rules" / "sigma" / "dns_tunneling_high_entropy.yml"
    rule = yaml.safe_load(rule_path.read_text(encoding="utf-8"))
    assert evaluate_sigma_rule(
        rule,
        {"QueryName": "4a7f9c2e81b04d3e9a2c1f8b7d6e5a4c9f01.c2tunnel.test", "QueryType": "TXT"},
    )
    assert not evaluate_sigma_rule(
        rule,
        {"QueryName": "d111111abcdef81234567890abcdef1234567890.cloudfront.net", "QueryType": "A"},
    )


def test_suricata_pcap_replay_triggers_all_four_rules(tmp_path: Path) -> None:
    pcap_path = tmp_path / "suite.pcap"
    generate_attack_suite_pcap(pcap_path)

    rules = []
    for p in sorted((ROOT / "rules" / "suricata").glob("*.rules")):
        rules.extend(parse_suricata_rules_file(p))

    alerts = evaluate_suricata_pcap(rules, pcap_path)
    triggered_sids = {a.sid for a in alerts}
    assert triggered_sids == {"9000001", "9000002", "9000003", "9000004"}
