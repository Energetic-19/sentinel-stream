import random
import uuid
from datetime import datetime, timedelta, timezone
from sentinel_stream.models import LogEvent, Severity

SERVICES = [
    ("postgres-db", 12.0, 3.0),
    ("redis-cache", 4.0, 1.5),
    ("auth-service", 28.0, 6.0),
    ("payments-api", 45.0, 10.0),
    ("api-gateway", 60.0, 12.0),
]

def generate_healthy_batch(count: int = 30, base_time: datetime | None = None) -> list[LogEvent]:
    """Generate normal baseline traffic across all 5 microservices."""
    now = base_time or datetime.now(timezone.utc)
    events: list[LogEvent] = []

    for i in range(count):
        svc, mean_lat, jitter = random.choice(SERVICES)
        latency = round(max(1.0, random.gauss(mean_lat, jitter)), 2)
        ts = now - timedelta(seconds=max(0, count - i))
        events.append(
            LogEvent(
                timestamp=ts,
                service=svc,
                severity=Severity.INFO,
                status_code=200,
                latency_ms=latency,
                trace_id=uuid.uuid4().hex[:12],
                message=f"Processed request cleanly on {svc}",
                raw_source="simulator",
            )
        )
    return events

def generate_chaos_scenario(scenario: str = "db_cascade") -> list[LogEvent]:
    """
    Generate a realistic outage scenario:
    - 'db_cascade': postgres-db fails first, triggering cascading errors in payments-api and api-gateway.
    - 'latency_spike': auth-service experiences severe response time degradation.
    """
    now = datetime.now(timezone.utc)
    events = generate_healthy_batch(count=35, base_time=now - timedelta(seconds=10))

    if scenario == "latency_spike":
        for i in range(6):
            events.append(
                LogEvent(
                    timestamp=now + timedelta(milliseconds=i * 150),
                    service="auth-service",
                    severity=Severity.WARN,
                    status_code=200,
                    latency_ms=round(random.uniform(420.0, 680.0), 2),
                    trace_id=uuid.uuid4().hex[:12],
                    message="Slow token verification query on auth-service",
                    raw_source="simulator",
                )
            )
        return events

    # Default: 'db_cascade' (upstream DB failure -> downstream cascade)
    for i in range(7):
        events.append(
            LogEvent(
                timestamp=now + timedelta(milliseconds=i * 100),
                service="postgres-db",
                severity=Severity.CRITICAL,
                status_code=503,
                latency_ms=round(random.uniform(900.0, 1500.0), 2),
                trace_id=uuid.uuid4().hex[:12],
                message="FATAL: remaining connection slots are reserved for superuser",
                raw_source="simulator",
            )
        )

    for i in range(7):
        events.append(
            LogEvent(
                timestamp=now + timedelta(seconds=1, milliseconds=i * 100),
                service="payments-api",
                severity=Severity.ERROR,
                status_code=502,
                latency_ms=round(random.uniform(950.0, 1600.0), 2),
                trace_id=uuid.uuid4().hex[:12],
                message="Upstream database connection timeout during charge capture",
                raw_source="simulator",
            )
        )

    for i in range(7):
        events.append(
            LogEvent(
                timestamp=now + timedelta(seconds=2, milliseconds=i * 100),
                service="api-gateway",
                severity=Severity.ERROR,
                status_code=504,
                latency_ms=round(random.uniform(1100.0, 1800.0), 2),
                trace_id=uuid.uuid4().hex[:12],
                message="Gateway timeout waiting for upstream payments-api",
                raw_source="simulator",
            )
        )

    return events