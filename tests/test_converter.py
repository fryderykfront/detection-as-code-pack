"""Unit tests for Sigma -> Lucene / Splunk / Wazuh XML conversion."""

import xml.etree.ElementTree as ET
from pathlib import Path

from dac_pack.converter import convert_sigma_directory

ROOT = Path(__file__).resolve().parent.parent


def test_convert_sigma_directory_all_targets(tmp_path: Path) -> None:
    written = convert_sigma_directory(ROOT / "rules" / "sigma", tmp_path, target="all")
    assert len(written["lucene"]) == 6
    assert len(written["splunk"]) == 6
    assert len(written["wazuh"]) == 6

    # Verify generated Wazuh XML files are well-formed XML
    for xml_path in written["wazuh"]:
        root = ET.parse(xml_path).getroot()
        assert root.tag == "group"
        assert root.find("rule") is not None

    # Verify Splunk query starts with index=*
    sample_spl = written["splunk"][0].read_text(encoding="utf-8")
    assert sample_spl.startswith("index=* ")

    # Verify Lucene query has boolean operators
    sample_lucene = written["lucene"][0].read_text(encoding="utf-8")
    assert "AND" in sample_lucene or "OR" in sample_lucene
