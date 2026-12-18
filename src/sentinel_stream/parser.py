import json
import re
from datetime import datetime, timezone
from sentinel_stream.models import LogEvent, Severity

# Matches common Nginx/HTTP access log lines:
# 10.0.1.12 -- [18/Dec/2026:08:30:00 +0000] "POST /api/v1/auth HTTP/1.1" 502 412.5ms service=auth-service
# 10.0.1.12 - - [18/Dec/2026:08:30:00 +0000] "POST /api/v1/auth HTTP/1.1" 502 412.5ms service=auth-service
NGINX_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]+" '
    r'(?P<status>\d{3})(?: (?P<latency>[\d.]+)ms)?(?: service=(?P<service>\S+))?'
)

# Matches structured key=value log lines:
# level=ERROR service=payments-api latency_ms=890.2 status=500 trace_id=abc123 msg="DB pool exhausted"
KV_PATTERN = re.compile(r'(\w+)=("[^"]*"|\S+)')

def _status_to_severity(status: int | None) -> Severity:
    if status is None:
        return Severity.INFO
    if status >= 500:
        return Severity.ERROR
    if status >= 400:
        return Severity.WARN
    return Severity.INFO   

def parse_log_line(raw_line: str, default_service: str = "unknown-service") -> LogEvent:
    """Parse raw log lines (JSON, Nginx-style access logs, or key=value pairs) into a LogEvent"""
    line = raw_line.strip() 
    if not line:
        raise ValueError("Empty log line")

    # 1. JSON Format
    if line.startswith("{") and line.endswith("}"):
        data = json.loads(line)
        sev_raw = str(data.get("severity") or data.get("level") or "").upper()
        status = data.get("status_code") or data.get("status")
        severity = Severity(sev_raw) if sev_raw in Severity.__members__ else _status_to_severity(status)

        ts_raw = data.get("timestamp")
        ts = datetime.fromisoformat(ts_raw) if isinstance(ts_raw, str) else datetime.now(timezone.utc)

        return LogEvent(
            timestamp=ts,
            service=data.get("service", default_service),
            environment=data.get("environment", "prod"),
            severity=severity,
            status_code=int(status) if status is not None else None,
            latency_ms=float(data["latency_ms"]) if data.get("latency_ms") is not None else None,
            trace_id=data.get("trace_id"),
            message=str(data.get("message") or data.get("msg") or "Log event")
        )

    # 2. Nginx / HTTP Access Log Format
    nginx_match = NGINX_PATTERN.match(line)
    if nginx_match:
        groups = nginx_match.groupdict()
        status = int(groups["status"])
        latency = float(groups["latency"]) if groups.get("latency") else None
        service = groups.get("service") or default_service
        return LogEvent(
            timestamp=datetime.now(timezone.utc),
            service=service,
            severity=_status_to_severity(status),
            status_code=status,
            latency_ms=latency,
            message=f"{groups['method']} {groups['path']} -> HTTP {status}",
            raw_source="nginx"
        )

    # 3. Key=Value Format
    pairs = dict(KV_PATTERN.findall(line))
    if pairs:
        cleaned = {k: v.strip('"') for k, v in pairs.items()}
        sev_raw = cleaned.get("level", cleaned.get("severity", "")).upper()
        status = int(cleaned["status"]) if "status" in cleaned and cleaned["status"].isdigit() else None
        severity = Severity(sev_raw) if sev_raw in Severity.__members__ else _status_to_severity(status)
        latency = float(cleaned["latency_ms"]) if "latency_ms" in cleaned else None

        return LogEvent(
            timestamp=datetime.now(timezone.utc),
            service=cleaned.get("service", default_service),
            environment=cleaned.get("env", "prod"),
            severity=severity,
            status_code=status,
            latency_ms=latency,
            trace_id=cleaned.get("trace_id"),
            message=cleaned.get("msg", cleaned.get("message", line)),
            raw_source="kv",
        )

    # 4. Fallback Unstructured Text
    lowered = line.lower()
    sev = Severity.ERROR if ("error" in lowered or "exception" in lowered) else (
       Severity.WARN if "warn" in lowered else Severity.INFO 
    )
    return LogEvent(
        timestamp=datetime.now(timezone.utc),
        service=default_service,
        severity=sev,
        message=line,
        raw_source="plaintext"
    )