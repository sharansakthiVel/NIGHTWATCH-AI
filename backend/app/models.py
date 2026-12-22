"""Pydantic request and response schemas for NIGHTWATCH AI."""

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
IncidentStatus = Literal["open", "investigating", "resolved", "false_positive"]


class LoginEventCreate(BaseModel):
    user: str = Field(..., min_length=1, max_length=120)
    timestamp: str = Field(..., min_length=10, max_length=64)
    status: str = Field(..., min_length=1, max_length=32)
    ip_address: Optional[str] = Field(default="0.0.0.0", max_length=64)
    city: Optional[str] = Field(default="Unknown", max_length=100)
    country: Optional[str] = Field(default="Unknown", max_length=100)
    device: Optional[str] = Field(default="Unknown", max_length=150)
    department: Optional[str] = Field(default="General", max_length=100)
    auth_method: Optional[str] = Field(default="Password", max_length=64)
    source: Optional[str] = Field(default="api", max_length=64)
    is_simulated: bool = Field(default=True)


class ScoreFactor(BaseModel):
    factor: str
    points: int
    detail: str


class DetectionRunRequest(BaseModel):
    brute_force_threshold: Optional[int] = Field(default=None, ge=2, le=100)
    brute_force_window_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    geo_distance_threshold_km: Optional[float] = Field(default=None, ge=100.0, le=20000.0)
    geo_time_window_minutes: Optional[int] = Field(default=None, ge=5, le=1440)
    unusual_hour_start: Optional[int] = Field(default=None, ge=0, le=23)
    unusual_hour_end: Optional[int] = Field(default=None, ge=0, le=23)
    correlation_window_hours: Optional[int] = Field(default=None, ge=1, le=720)


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus
    analyst_note: Optional[str] = Field(default=None, max_length=1000)


class ReplayStartRequest(BaseModel):
    speed_ms: Optional[int] = Field(default=900, ge=100, le=5000)
    step_size: Optional[int] = Field(default=1, ge=1, le=20)
    dataset: Optional[str] = Field(default="sample")


class ReplayStepRequest(BaseModel):
    steps: int = Field(default=1, ge=1, le=50)


class ApiResponse(BaseModel):
    status: str = "ok"
    message: str
    data: Any = None
