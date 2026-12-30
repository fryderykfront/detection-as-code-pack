FROM python:3.12-slim

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

COPY pyproject.toml README.md ./
COPY src/ src/
COPY rules/ rules/
COPY fixtures/ fixtures/
COPY scripts/ scripts/

RUN uv sync --no-editable

RUN uv run python scripts/generate_fixtures.py

CMD ["sh", "-c", "uv run dac lint rules/ --strict && uv run dac convert rules/sigma --target all --out-dir converted/ && uv run dac test rules/ fixtures/logs --pcap fixtures/pcaps/attack_suite.pcap --json-out reports/eval_report.json --md-out reports/detection_report.md"]
