"""Pydantic data models for rules, linting, evaluation metrics, and reporting."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RuleFormat(StrEnum):
    SIGMA = "sigma"
    WAZUH = "wazuh"
    SURICATA = "suricata"


class LintSeverity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


class LintIssue(BaseModel):
    rule_path: str
    rule_format: RuleFormat
    severity: LintSeverity
    message: str


class RuleMetadata(BaseModel):
    rule_id: str
    title: str
    rule_format: RuleFormat
    path: str
    level: str = "medium"
    mitre_techniques: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)


class RuleEvalMetrics(BaseModel):
    rule_id: str
    title: str
    rule_format: RuleFormat
    mitre_techniques: list[str] = Field(default_factory=list)
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    failed_cases: list[str] = Field(default_factory=list)

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom > 0 else 1.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom > 0 else 1.0

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return self.fp / denom if denom > 0 else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r) / (p + r) if (p + r) > 0 else 0.0

    @property
    def passed(self) -> bool:
        return self.fp == 0 and self.fn == 0


class PcapAlert(BaseModel):
    sid: str
    msg: str
    mitre_techniques: list[str] = Field(default_factory=list)
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    summary: str = ""


class EvaluationReport(BaseModel):
    total_rules: int
    rules_passed: int
    rules_failed: int
    total_tp: int
    total_fp: int
    total_tn: int
    total_fn: int
    overall_precision: float
    overall_recall: float
    overall_fpr: float
    overall_f1: float
    mitre_coverage: dict[str, list[str]]
    per_rule: list[RuleEvalMetrics]
    pcap_alerts: list[PcapAlert] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)
