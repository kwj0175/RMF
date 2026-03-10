from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator


class PayloadSchema(BaseModel):
    severity: str
    port: list[int] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    protocol: list[str] = Field(default_factory=list)
    threat: list[str] = Field(default_factory=list)
    TTP: list[str] = Field(default_factory=list)
    files_checked: list[str] = Field(default_factory=list)


class ResultPhaseSchema(BaseModel):
    phase: str
    status: str
    model_config = {"extra": "allow"}


class ScanResultIn(BaseModel):
    """JSON 파일에서 파싱하는 입력 스키마"""
    date: datetime
    control_family: list[str]
    check_target: str
    discussion: str | None = None
    check_content: str | None = None
    fix_text: str | None = None
    payload: PayloadSchema
    results: list[ResultPhaseSchema]

    @field_validator("results")
    @classmethod
    def must_have_two_phases(cls, v: list) -> list:
        if len(v) != 2:
            raise ValueError("results must have exactly 2 elements (detect and remediate)")
        return v


class ScanResultOut(BaseModel):
    id: int
    check_id: str
    date: datetime
    control_family: list[str]
    check_target: str
    discussion: str | None
    check_content: str | None
    fix_text: str | None
    severity: str
    port: list[int] | None
    service: list[str] | None
    protocol: list[str] | None
    threat: list[str] | None
    ttp: list[str] | None
    files_checked: list[str] | None
    detect_status: str
    detect_detail: dict[str, Any] | None
    remediate_status: str
    remediate_detail: dict[str, Any] | None
    content_hash: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanResultSummary(BaseModel):
    id: int
    check_id: str
    check_target: str
    severity: str
    detect_status: str
    remediate_status: str
    date: datetime

    model_config = {"from_attributes": True}


class StatsOut(BaseModel):
    total: int
    pass_count: int
    fail_count: int
    skipped_count: int
    high: int
    medium: int
    low: int
    by_category: dict[str, dict[str, int]]
