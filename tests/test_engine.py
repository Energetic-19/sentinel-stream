from datetime import datetime, timedelta, timezone
from pathlib import Path
from sentinel_stream.detector import AnomalyDetector
from sentinel_stream.models import IncidentStatus, LogEvent, Severity
from sentinel_stream.parser import parse_log_line
from sentinel_stream.storage import TelemetryStore

def test_parse_json_nginx_and_kv_log_formats():
    json_line = '{"service": "auth-service", "level": "ERROR", "status_code": 500, "latency_ms": 312.4, "message": "Token failure"}'
    ev_json = parse_log_line(json_line)
    assert ev_json.service == "auth-service"
    assert ev_json.severity == Severity.ERROR
    assert ev_json.latency_ms == 312.4

    nginx_line = '10.0.0.5 - - [18/Dec/2026:10:00:00 +0000] "POST /pay HTTP/1.1" 502 450.0ms service=payments-api'
    ev_nginx = parse_log_line(nginx_line)
    assert ev_nginx.service == "payments-api"
    assert ev_nginx.status_code == 502
    assert ev_nginx.raw_source == "nginx"

    kv_line = 'level=WARN service=worker-service latency_ms=190.5 msg="Queue depth high"'
    ev_kv = parse_log_line(kv_line)
    assert ev_kv.service == "worker-service"
    assert ev_kv.severity == Severity.WARN
    assert ev_kv.raw_source == "kv"

def test_detector_flags_latency_zscore_spike():
    detector = AnomalyDetector(window_seconds=60, zscore_threshold=2.5, min_samples=5)
    base = datetime.now(timezone.utc)

    # 5 steady baseline events (~20ms)
    for i, lat in enumerate([19.0, 20.5, 20.0, 19.5, 21.0]):
        inc = detector.process_event(
            LogEvent(timestamp=base + timedelta(seconds=i), service="auth-service", latency_ms=lat, message="ok")
        )
        assert inc is None

    # 6th event spikes to 250ms -> triggers LATENCY_SPIKE
    spike_inc = detector.process_event(
        LogEvent(timestamp=base + timedelta(seconds=6), service="auth-service", latency_ms=250.0, message="slow")
    )
    assert spike_inc is not None
    assert spike_inc.anomaly_type == "LATENCY_SPIKE"
    assert spike_inc.status == IncidentStatus.OPEN

def test_detector_correlates_upstream_root_cause_cascade():
    detector = AnomalyDetector(window_seconds=60, error_rate_threshold_pct=20.0, min_samples=5)
    base = datetime.now(timezone.utc)

    # Trigger incident on upstream postgres-db first
    for i in range(5):
        detector.process_event(
            LogEvent(
                timestamp=base + timedelta(seconds=i),
                service="postgres-db",
                severity=Severity.CRITICAL,
                status_code=503,
                latency_ms=1200.0,
                message="DB down",
            )
        )

    # Downstream payments-api fails right after -> should attribute root_cause_service to postgres-db
    cascade_inc = None
    for i in range(5):
        cascade_inc = detector.process_event(
            LogEvent(
                timestamp=base + timedelta(seconds=5 + i),
                service="payments-api",
                severity=Severity.ERROR,
                status_code=502,
                latency_ms=1100.0,
                message="Upstream DB timeout",
            )
        )

    assert cascade_inc is not None
    assert cascade_inc.service == "payments-api"
    assert cascade_inc.root_cause_service == "postgres-db"
    assert cascade_inc.anomaly_type == "UPSTREAM_CASCADE"

def test_duckdb_telemetry_store_persists_events_and_incidents(tmp_path: Path):
    db_file = tmp_path / "test_sentinel.duckdb"
    store = TelemetryStore(db_path=db_file)
    detector = AnomalyDetector(min_samples=5)
    base = datetime.now(timezone.utc)

    for i in range(5):
        ev = LogEvent(
            timestamp=base + timedelta(seconds=i),
            service="postgres-db",
            severity=Severity.ERROR,
            status_code=500,
            latency_ms=800.0,
            message="DB error",
        )
        store.insert_event(ev)
        inc = detector.process_event(ev)
        if inc:
            store.upsert_incident(inc)

    summary = store.fetch_service_summary()
    assert len(summary) == 1
    assert summary[0]["service"] == "postgres-db"
    assert summary[0]["total_logs"] == 5

    incidents = store.fetch_incidents()
    assert len(incidents) == 1
    assert incidents[0]["service"] == "postgres-db"