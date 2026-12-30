.PHONY: install lint format validate convert test report demo docker-build docker-demo clean

install:
	uv sync

lint:
	uv run ruff check src tests scripts

format:
	uv run ruff format src tests scripts

validate:
	uv run dac lint rules/

convert:
	uv run dac convert rules/sigma --target all --out-dir converted/

fixtures/pcaps/attack_suite.pcap: scripts/generate_fixtures.py
	uv run python scripts/generate_fixtures.py

test:
	uv run pytest -v

report:
	uv run dac test rules/ fixtures/logs --json-out reports/eval_report.json --md-out reports/detection_report.md

demo: fixtures/pcaps/attack_suite.pcap
	uv run dac lint rules/
	uv run dac convert rules/sigma --target all --out-dir converted/
	uv run dac test rules/ fixtures/logs --pcap fixtures/pcaps/attack_suite.pcap --json-out reports/eval_report.json --md-out reports/detection_report.md

docker-build:
	docker build -t detection-as-code-pack .

docker-demo: docker-build
	docker run --rm -v "$(PWD)/reports:/app/reports" detection-as-code-pack

clean:
	rm -rf reports converted fixtures/pcaps/*.pcap .pytest_cache .ruff_cache dist build
