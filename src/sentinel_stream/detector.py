import math
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from sentinel_stream.models import Incident, IncidentStatus, LogEvent, Severity, WindowMetrics

# Service dependency graph: key depends on values (upstream dependencies)
DEFAULT_DEPENDENCY_GRAPH: dict[str, list[str]] = {
    "api-gateway": ["auth-service", "payments-api", "postgres-db"],
    "payments-api": ["postgres-db", "redis-cache"],
    "auth-service": ["postgres-db", "redis-cache"],
    "worker-service": ["postgres-db"],
}

class AnomalyDetector:
    """Sliding-window statistical anomaly detector with upstream root-cause correlation."""

    def __init__(
        self,
        window_seconds: int = 60,
        zscore_threshold: float = 2.5,
        error_rate_threshold_pct: float = 20.0,
        min_samples: int = 5,
        dependency_graph: dict[str, list[str]] | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.zscore_threshold = zscore_threshold
        self.error_rate_threshold_pct = error_rate_threshold_pct
        self.min_samples = min_samples
        self.dependency_graph = dependency_graph or DEFAULT_DEPENDENCY_GRAPH

        self._events_by_service: dict[str, deque[LogEvent]] = {}
        self._active_incidents: dict[str, Incident] = {}

    def _evict_expired(self, service: str, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.window_seconds)
        queue = self._events_by_service.get(service)
        if not queue:
            return
        while queue and queue[0].timestamp < cutoff:
            queue.popleft()

    def compute_metrics(self, service: str, now: datetime | None = None) -> WindowMetrics:
        ref_time = now or datetime.now(timezone.utc)
        self._evict_expired(service, ref_time)
        events = list(self._events_by_service.get(service, []))
        total = len(events)

        if total == 0:
            return WindowMetrics(
                service=service,
                window_seconds=self.window_seconds,
                total_events=0,
                error_count=0,
                error_rate_pct=0.0,
                avg_latency_ms=0.0,
                p95_latency_ms=0.0,
                latency_zscore=0.0,
            )

        error_count = sum(1 for e in events if e.severity in (Severity.ERROR, Severity.CRITICAL))
        error_rate = round((error_count / total) * 100.0, 2)

        latencies = [e.latency_ms for e in events if e.latency_ms is not None]
        if not latencies:
            return WindowMetrics(
                service=service,
                window_seconds=self.window_seconds,
                total_events=total,
                error_count=error_count,
                error_rate_pct=error_rate,
                avg_latency_ms=0.0,
                p95_latency_ms=0.0,
                latency_zscore=0.0,
            )

        sorted_lat = sorted(latencies)
        avg_lat = sum(sorted_lat) / len(sorted_lat)
        p95_idx = min(len(sorted_lat) - 1, int(math.ceil(0.95 * len(sorted_lat))) - 1)
        p95_lat = sorted_lat[p95_idx]

        # Compare latest latency against historical baseline in the window
        zscore = 0.0
        if len(latencies) >= self.min_samples:
            baseline = latencies[:-1]
            latest = latencies[-1]
            mean = sum(baseline) / len(baseline)
            variance = sum((x - mean) ** 2 for x in baseline) / len(baseline)
            std_dev = math.sqrt(variance)
            if std_dev > 0:
                zscore = (latest - mean) / std_dev

        return WindowMetrics(
            service=service,
            window_seconds=self.window_seconds,
            total_events=total,
            error_count=error_count,
            error_rate_pct=error_rate,
            avg_latency_ms=round(avg_lat, 2),
            p95_latency_ms=round(p95_lat, 2),
            latency_zscore=round(zscore, 2),
        )

    def _find_upstream_root_cause(self, service: str) -> str:
        """Walk upstream dependencies to check if another service already has an open incident."""
        for upstream in self.dependency_graph.get(service, []):
            if upstream in self._active_incidents:
                return self._active_incidents[upstream].root_cause_service or upstream
        return service

    def process_event(self, event: LogEvent) -> Incident | None:
        """Ingest one LogEvent, update sliding window, and open/update an Incident if anomalous."""
        service = event.service
        if service not in self._events_by_service:
            self._events_by_service[service] = deque()

        self._events_by_service[service].append(event)
        metrics = self.compute_metrics(service, now=event.timestamp)

        if metrics.total_events < self.min_samples:
            return None

        anomaly_type: str | None = None
        summary = ""
        sev = Severity.WARN

        if metrics.error_rate_pct >= self.error_rate_threshold_pct:
            anomaly_type = "ERROR_BURST"
            sev = Severity.CRITICAL if metrics.error_rate_pct >= 50.0 else Severity.ERROR
            summary = f"Error rate spiked to {metrics.error_rate_pct}% ({metrics.error_count}/{metrics.total_events} events)"
        elif metrics.latency_zscore >= self.zscore_threshold:
            anomaly_type = "LATENCY_SPIKE"
            sev = Severity.WARN
            summary = f"Latency spike detected (latest={event.latency_ms}ms, avg={metrics.avg_latency_ms}ms, z={metrics.latency_zscore})"

        if not anomaly_type:
            # Auto-resolve active incident if service returns to healthy baseline
            if service in self._active_incidents and metrics.error_rate_pct < 5.0:
                resolved = self._active_incidents.pop(service)
                resolved.status = IncidentStatus.RESOLVED
                resolved.updated_at = event.timestamp
                return resolved
            return None

        root_cause = self._find_upstream_root_cause(service)
        if root_cause != service:
            anomaly_type = "UPSTREAM_CASCADE"
            summary = f"Cascading impact from {root_cause}: {summary}"

        if service in self._active_incidents:
            inc = self._active_incidents[service]
            inc.updated_at = event.timestamp
            inc.event_count += 1
            inc.severity = sev
            inc.summary = summary
            inc.metric_snapshot = metrics.model_dump()
            return inc

        new_incident = Incident(
            incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}",
            service=service,
            root_cause_service=root_cause,
            anomaly_type=anomaly_type,
            severity=sev,
            status=IncidentStatus.OPEN,
            summary=summary,
            metric_snapshot=metrics.model_dump(),
            opened_at=event.timestamp,
            updated_at=event.timestamp,
            event_count=1,
        )
        self._active_incidents[service] = new_incident
        return new_incident

    def get_active_incidents(self) -> list[Incident]:
        return list(self._active_incidents.values())

    def get_all_metrics(self) -> list[WindowMetrics]:
        now = datetime.now(timezone.utc)
        return [self.compute_metrics(svc, now=now) for svc in sorted(self._events_by_service.keys())]