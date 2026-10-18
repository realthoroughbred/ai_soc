"""Shared validated records. Missing observations are represented by None."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Event(BaseModel):
    model_config = ConfigDict(extra="ignore")
    event_id: str
    timestamp: datetime | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    agent_id: str | None = None
    rule_id: str | None = None
    rule_level: int | None = Field(default=None, ge=0, le=16)
    rule_description: str = ""
    category: str = "unknown"
    full_log: str = ""
    username: str | None = None
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    source: str = "file"
    synthetic: bool = False
    raw: dict[str, Any] = Field(default_factory=dict)
    normalization_warnings: list[str] = Field(default_factory=list)

    @field_validator("timestamp")
    @classmethod
    def aware_timestamp(cls, value: datetime | None) -> datetime | None:
        if value is not None:
            if value.tzinfo is None:
                raise ValueError("Timestamp must include timezone")
            return value.astimezone(timezone.utc)
        return value


class AnalysisResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analysis_id: str = Field(default_factory=lambda: uuid4().hex)
    event_id: str
    classification: Literal["normal", "false_positive", "attack", "deferred"]
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Literal["info", "low", "medium", "high", "critical", "unknown"]
    summary: str
    evidence: list[str]
    recommended_actions: list[str]
    related_rule_ids: list[str]
    source_ip: str | None
    timestamp: datetime = Field(default_factory=utc_now)
    mode: Literal["demo_rules", "ollama", "agent"] = "demo_rules"
    model: str | None = None
    status: str = "completed"
    limitations: list[str] = Field(default_factory=list)
    statistics: dict[str, Any] = Field(default_factory=dict)
    tool_trace: list[dict[str, Any]] = Field(default_factory=list)


LABELS = {"normal": "정상", "false_positive": "오탐", "attack": "공격", "deferred": "분석 보류"}
