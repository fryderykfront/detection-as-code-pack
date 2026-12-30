# Detection-as-Code Pack (`detection-as-code-pack`)

A version-controlled library of **14 custom detection rules** across **Sigma**, **Wazuh XML**, and **Suricata** mapped to **MITRE ATT&CK**, paired with a Python Detection-as-Code CLI (`dac`) for automated linting, multi-SIEM Sigma conversion, synthetic PCAP replay, and True Positive / False Positive (TP/FP) regression testing in CI.

## Architecture

```mermaid
flowchart LR
    subgraph Rules["Version-Controlled Rules (14)"]
        S["Sigma YAML (6)"]
        W["Wazuh XML (4)"]
        N["Suricata .rules (4)"]
    end

    subgraph Pipeline["dac CLI & GitHub Actions CI"]
        L["dac lint --strict\nSchema, IDs, Regex, MITRE"]
        C["dac convert\nLucene / Splunk / Wazuh XML"]
        E["dac test\nTP/FP Log & PCAP Evaluation"]
    end

    subgraph Fixtures["Validation Data"]
        Logs["Synthetic Attack (TP) +\nBenign Baseline (FP) JSONL"]
        Pcap["Synthetic Attack Suite PCAP\n(libpcap generator)"]
    end

    subgraph Outputs["Artifacts"]
        Conv["converted/\nSIEM Queries"]
        Rep["reports/detection_report.md\n+ eval_report.json"]
    end

    Rules --> L
    S --> C --> Conv
    Rules --> E
    Fixtures --> E --> Rep
```

## Rule Catalog & MITRE ATT&CK Coverage

| Format | Rule ID | Detection Title | MITRE ATT&CK | Category |
| :--- | :--- | :--- | :--- | :--- |
| `sigma` | `6d4a9b10-...0001` | Certutil Remote File Download (LOLBin) | `T1105`, `T1140` | LOLBins |
| `sigma` | `6d4a9b10-...0002` | Suspicious Encoded PowerShell Execution | `T1059.001`, `T1027` | Execution / Evasion |
| `sigma` | `6d4a9b10-...0003` | LSASS Process Memory Access for Credential Dumping | `T1003.001` | Credential Access |
| `sigma` | `6d4a9b10-...0004` | PsExec Remote Service Creation for Lateral Movement | `T1021.002`, `T1569.002` | Lateral Movement |
| `sigma` | `6d4a9b10-...0005` | Linux SSH Brute-Force Authentication Failures | `T1110.001` | Brute Force |
| `sigma` | `6d4a9b10-...0006` | Potential DNS Tunneling via Long Encoded Subdomain Query | `T1071.004`, `T1048.003` | DNS Tunneling |
| `wazuh` | `100100` | SSH Brute-Force (5+ failed logins within 60s) | `T1110.001` | Brute Force |
| `wazuh` | `100200` | Suspicious `/etc/shadow` Access by Non-Auth Binary | `T1003.008` | Credential Access |
| `wazuh` | `100300` | Windows LOLBin Proxy Execution (`mshta`/`regsvr32`/`rundll32`) | `T1218.005`, `T1218.010` | LOLBins |
| `wazuh` | `100400` | Suspicious Shell Spawned by WinRM (`wsmprovhost.exe`) | `T1021.006` | Lateral Movement |
| `suricata` | `sid:9000001` | Potential DNS Tunneling Long Encoded Subdomain | `T1071.004` | DNS Tunneling |
| `suricata` | `sid:9000002` | Suspicious HTTP C2 Beacon URI and Agent | `T1071.001` | C2 Beaconing |
| `suricata` | `sid:9000003` | Potential PsExec SMB Lateral Movement via `ADMIN$` | `T1021.002` | Lateral Movement |
| `suricata` | `sid:9000004` | Potential SSH Brute-Force Connection Burst (5 in 60s) | `T1110.001` | Brute Force |

## Quickstart

### Local (with `uv`)

```bash
# Install dependencies
make install

# Run the full pipeline: generate PCAP, lint all 14 rules, convert Sigma, run TP/FP + PCAP tests
make demo

# Run unit tests & code linter
make test
make lint
```

### Docker (One-Command Reproducibility)

```bash
make docker-demo
```

Reports are written to `reports/detection_report.md` and `reports/eval_report.json`.

## CLI Usage

```bash
# 1. Lint Sigma YAML, Wazuh XML, and Suricata rules
uv run dac lint rules/ --strict

# 2. Convert Sigma rules to Elasticsearch/Lucene, Splunk SPL, and Wazuh XML
uv run dac convert rules/sigma --target all --out-dir converted/

# 3. Execute TP/FP regression suite + Suricata PCAP replay
uv run dac test rules/ fixtures/logs \
  --pcap fixtures/pcaps/attack_suite.pcap \
  --json-out reports/eval_report.json \
  --md-out reports/detection_report.md
```

## Validation & Metrics

Every commit runs through `.github/workflows/ci.yml`:
1. **Static Linting (`ruff` + `dac lint --strict`)**: Enforces valid UUIDs, Wazuh custom IDs (`>= 100000`), unique Suricata SIDs, compilable regexes/PCREs, valid Sigma condition references, and mandatory MITRE ATT&CK tags.
2. **Sigma Conversion (`dac convert`)**: Compiles all Sigma rules into Lucene, Splunk SPL, and Wazuh XML.
3. **TP/FP Regression (`dac test`)**: Evaluates all 14 rules against synthetic attack logs (True Positives) and benign enterprise baselines (False Positive checks) plus a generated synthetic attack PCAP. Fails CI on any FP or FN (`Precision = 100%`, `Recall = 100%`, `FPR = 0%` on regression fixtures).

## Project Structure

```text
detection-as-code-pack/
├── .github/workflows/ci.yml          # Automated CI pipeline
├── rules/
│   ├── sigma/                        # 6 Sigma YAML rules
│   ├── wazuh/                        # 4 Wazuh custom XML rules
│   └── suricata/                     # 4 Suricata .rules files
├── fixtures/
│   ├── logs/{sigma,wazuh,suricata}/  # TP/FP JSONL regression fixtures
│   └── pcaps/                        # Generated attack suite PCAP
├── scripts/generate_fixtures.py      # Synthetic libpcap generator
├── src/dac_pack/
│   ├── cli.py                        # Typer + Rich CLI
│   ├── models.py                     # Pydantic schemas for rules & metrics
│   ├── validators/                   # Sigma, Wazuh, Suricata linters
│   ├── engine/                       # Deterministic TP/FP & PCAP evaluators
│   ├── converter.py                  # Sigma -> Lucene / Splunk / Wazuh XML
│   ├── pcap_io.py                    # Zero-dependency libpcap reader/writer
│   └── reporting.py                  # Markdown & JSON report generator
└── tests/                            # pytest unit & CLI integration tests
```

---

## Development & Continuation Guide

Use this section when returning to the repository to add new detections, expand engine coverage, or integrate live SIEM/IDS tooling.

### 1. How to Add a New Detection Rule

1. **Create the rule file** in the appropriate directory:
   - **Sigma:** `rules/sigma/<rule_name>.yml` — include a unique UUIDv4 `id`, valid `status`/`level`, `attack.tXXXX` tags, and a `detection.condition`.
   - **Wazuh:** `rules/wazuh/<id>_<rule_name>.xml` — use a unique custom rule `id >= 100000`, `level` in `0..15`, `<description>`, and `<mitre><id>...</id></mitre>`.
   - **Suricata:** `rules/suricata/<rule_name>.rules` — use a unique `sid` (e.g., `9000005+`), `msg`, `rev`, `classtype`, and `metadata:mitre_technique TXXXX;`.
2. **Add matching TP/FP regression fixtures** in `fixtures/logs/<format>/<rule_stem>.jsonl`:
   - Each line is a JSON object with `name`, `expected_match` (`true` for True Positives, `false` for benign False Positive checks), and either `event` (single log) or `events` (ordered list with `timestamp` for frequency/threshold rules).
   - Aim for at least **2 True Positives** (variants/evasion attempts) and **2–3 realistic False Positive controls** (legitimate admin/system baseline events).
3. **(Optional) Add network traffic** to `scripts/generate_fixtures.py` for new Suricata rules so they are validated during PCAP replay.
4. **Update counts in tests** (if adding rules) in `tests/test_validators.py`, `tests/test_converter.py`, and `tests/test_cli.py`, then verify:

```bash
make format && make lint && make test && make demo
```

### 2. Where to Extend the Engine

| Goal | File to Edit |
| :--- | :--- |
| Add Sigma modifiers (e.g., `base64offset`, `cidr`, `windash`) | `src/dac_pack/engine/sigma_eval.py` |
| Add Sigma conversion backends (e.g., Microsoft Sentinel KQL, QRadar AQL) | `src/dac_pack/converter.py` |
| Support additional Wazuh tags (`<same_source_ip/>`, `<if_sid>`, `<negate>`) | `src/dac_pack/engine/wazuh_eval.py` |
| Support TLS SNI / JA3 / HTTP headers in PCAP replay | `src/dac_pack/pcap_io.py` & `src/dac_pack/engine/suricata_eval.py` |
| Export MITRE ATT&CK Navigator JSON layer | `src/dac_pack/reporting.py` & `src/dac_pack/cli.py` |

### 3. Roadmap & Next Milestones

- [ ] **Phase 2 — Live Engine CI Verification:** Add Docker-based CI jobs running official `suricata -T -r fixtures/pcaps/attack_suite.pcap` and `wazuh-logtest` against the rule pack.
- [ ] **Phase 3 — `pySigma` Integration:** Optionally plug in `pySigma` + `sigma-cli` pipelines (Sysmon/Windows/Linux field mappings) alongside the built-in lightweight converter.
- [ ] **Phase 4 — MITRE ATT&CK Navigator Export:** Add `dac coverage --navigator-out reports/attack_layer.json` to visualize rule coverage directly in ATT&CK Navigator.
- [ ] **Phase 5 — Atomic Red Team & Real Telemetry Expansion:** Add 10+ additional rules (Kerberoasting `T1558.003`, DCSync `T1003.006`, Scheduled Task persistence `T1053.005`, Reverse Shell `T1059.004`, Sudo abuse `T1548.003`) tested against real Atomic Red Team / EVTX / Sysmon logs.
- [ ] **Phase 6 — Mini-SOC Integration:** Import this pack directly into `mini-soc-homelab` (Wazuh Manager + Suricata container mounts) via Git submodule or release tarball.

## Limitations & Trade-Offs

- **Lightweight Local Evaluators vs. Production Engines:** The built-in Python evaluators in `src/dac_pack/engine/` are intentionally lightweight and deterministic so CI runs in milliseconds without spinning up full SIEM/IDS daemons. Production deployments should also validate converted rules against live Wazuh `wazuh-logtest` and Suricata `-T -r`.
- **Synthetic Fixtures:** Included JSONL logs and PCAPs model Atomic Red Team patterns and common enterprise false positives (SCCM, Windows Defender, Microsoft CRL, CloudFront). Real-world environments require baseline tuning against 7–30 days of production telemetry to measure true alert volume and FPR at scale.
