from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field

class Severity(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"

class IncidentStatus(str, Enum):
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"

class LogEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    service: str
    environment: str = "prod"
    severity: Severity = Severity.INFO
    status_code: int | None = None
    latency_ms: float | None = None
    trace_id: str | None = None
    message: str
    raw_source: str = "json"

class WindowMetrics(BaseModel):
    service: str
    window_seconds: int
    total_events: int
    error_count: int
    error_rate_pct: float
    avg_latency_ms: float
    p95_latency_ms: float
    latency_zscore: float

class Incident(BaseModel):
    incident_id: str
    service: str
    root_cause_service: str | None = None
    anomaly_type: str # LATENCY_SPIKE, ERROR_BURST,UPSTREAM_CASCADE
    severity: Severity
    status: IncidentStatus = IncidentStatus.OPEN
    summary: str
    metric_snapshot: dict
    opened_at: datetime
    updated_at: datetime
    event_count: int = 1