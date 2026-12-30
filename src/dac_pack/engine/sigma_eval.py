"""Lightweight Sigma detection engine for deterministic TP/FP testing."""

from __future__ import annotations

import re
from typing import Any


def _match_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    if actual is None:
        return False
    actual_str = str(actual)
    exp_str = str(expected)

    if "re" in modifiers:
        return re.search(exp_str, actual_str) is not None

    actual_low = actual_str.lower()
    exp_low = exp_str.lower()

    if "contains" in modifiers:
        return exp_low in actual_low
    if "startswith" in modifiers:
        return actual_low.startswith(exp_low)
    if "endswith" in modifiers:
        return actual_low.endswith(exp_low)
    return actual_low == exp_low


def _match_field_expr(event: dict[str, Any], field_expr: str, expected: Any) -> bool:
    parts = field_expr.split("|")
    field_name = parts[0]
    modifiers = parts[1:]
    actual = event.get(field_name)

    if isinstance(expected, list):
        if "all" in modifiers:
            return all(_match_value(actual, item, modifiers) for item in expected)
        return any(_match_value(actual, item, modifiers) for item in expected)
    return _match_value(actual, expected, modifiers)


def _match_selection(event: dict[str, Any], selection: Any) -> bool:
    if isinstance(selection, dict):
        return all(_match_field_expr(event, k, v) for k, v in selection.items())
    if isinstance(selection, list):
        return any(_match_selection(event, item) for item in selection)
    return False


class _ConditionParser:
    """Recursive-descent boolean parser for Sigma conditions."""

    TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*]+")

    def __init__(self, condition: str, results: dict[str, bool]) -> None:
        self.tokens = self.TOKEN_RE.findall(condition)
        self.pos = 0
        self.results = results

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        return self._parse_or()

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        if (tok := self._peek()) is not None and tok.lower() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            return False
        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() == ")":
                self._consume()
            return val

        # Quantifier syntax: "1 of selection_*" or "all of them"
        if (
            tok.lower() in {"1", "all"}
            and self.pos + 2 < len(self.tokens)
            and self.tokens[self.pos + 1].lower() == "of"
        ):
            quant = self._consume().lower()
            self._consume()  # "of"
            target = self._consume()
            if target.lower() == "them":
                matched_keys = list(self.results.keys())
            else:
                prefix = target.replace("*", "")
                matched_keys = [k for k in self.results if k.startswith(prefix)]
            vals = [self.results[k] for k in matched_keys]
            return all(vals) if quant == "all" else any(vals)

        ident = self._consume()
        return self.results.get(ident, False)


def evaluate_sigma_rule(rule_dict: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a parsed Sigma YAML rule against a single log event."""
    detection = rule_dict.get("detection", {})
    condition = str(detection.get("condition", ""))
    selection_results = {
        key: _match_selection(event, val) for key, val in detection.items() if key != "condition"
    }
    parser = _ConditionParser(condition, selection_results)
    return parser.parse()
