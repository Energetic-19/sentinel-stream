import json
from pathlib import Path
import duckdb
from sentinel_stream.models import Incident, LogEvent

DEFAULT_DB_PATH = Path("sentinel.duckdb")

class TelemetryStore:
    """Analytical DuckDB store for log events and correlated incidents."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> duckdb.DuckDBPyConnection:
        return duckdb.connect(self.db_path)

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS log_events (
                    timestamp TIMESTAMP,
                    service VARCHAR,
                    environment VARCHAR,
                    severity VARCHAR,
                    status_code INTEGER,
                    latency_ms DOUBLE,
                    trace_id VARCHAR,
                    message VARCHAR,
                    raw_source VARCHAR
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id VARCHAR PRIMARY KEY,
                    service VARCHAR,
                    root_cause_service VARCHAR,
                    anomaly_type VARCHAR,
                    severity VARCHAR,
                    status VARCHAR,
                    summary VARCHAR,
                    metric_snapshot VARCHAR,
                    opened_at TIMESTAMP,
                    updated_at TIMESTAMP,
                    event_count INTEGER
                );
                """
            )

    def insert_event(self, event: LogEvent) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO log_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    event.timestamp,
                    event.service,
                    event.environment,
                    event.severity.value,
                    event.status_code,
                    event.latency_ms,
                    event.trace_id,
                    event.message,
                    event.raw_source,
                ],
            )

    def upsert_incident(self, incident: Incident) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT (incident_id) DO UPDATE SET
                    root_cause_service = excluded.root_cause_service,
                    anomaly_type = excluded.anomaly_type,
                    severity = excluded.severity,
                    status = excluded.status,
                    summary = excluded.summary,
                    metric_snapshot = excluded.metric_snapshot,
                    updated_at = excluded.updated_at,
                    event_count = excluded.event_count;
                """,
                [
                    incident.incident_id,
                    incident.service,
                    incident.root_cause_service,
                    incident.anomaly_type,
                    incident.severity.value,
                    incident.status.value,
                    incident.summary,
                    json.dumps(incident.metric_snapshot),
                    incident.opened_at,
                    incident.updated_at,
                    incident.event_count,
                ],
            )

    def fetch_service_summary(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    service,
                    COUNT(*) AS total_logs,
                    SUM(CASE WHEN severity IN ('ERROR', 'CRITICAL') THEN 1 ELSE 0 END) AS error_logs,
                    ROUND(AVG(latency_ms), 2) AS avg_latency_ms,
                    ROUND(MAX(latency_ms), 2) AS max_latency_ms
                FROM log_events
                GROUP BY service
                ORDER BY error_logs DESC, avg_latency_ms DESC;
                """
            ).fetchall()
            cols = ["service", "total_logs", "error_logs", "avg_latency_ms", "max_latency_ms"]
            return [dict(zip(cols, r)) for r in rows]

    def fetch_incidents(self, limit: int = 20) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    incident_id, service, root_cause_service, anomaly_type,
                    severity, status, summary, updated_at, event_count
                FROM incidents
                ORDER BY updated_at DESC
                LIMIT ?;
                """,
                [limit],
            ).fetchall()
            cols = [
                "incident_id", "service", "root_cause_service", "anomaly_type",
                "severity", "status", "summary", "updated_at", "event_count",
            ]
            return [dict(zip(cols, r)) for r in rows]