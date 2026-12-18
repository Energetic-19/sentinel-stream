from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from sentinel_stream.detector import AnomalyDetector
from sentinel_stream.models import Incident, LogEvent, WindowMetrics
from sentinel_stream.parser import parse_log_line
from sentinel_stream.simulator import generate_chaos_scenario
from sentinel_stream.storage import TelemetryStore

app = FastAPI(
    title="Sentinel-Stream Telemetry & Anomaly API",
    description="Real-time log ingestion, sliding-window anomaly detection, and root-cause correlation.",
    version="0.1.0",
)

detector = AnomalyDetector()
store = TelemetryStore()

class RawLogPayload(BaseModel):
    line: str
    default_service: str = "external-app"

class IngestResponse(BaseModel):
    accepted: bool
    event: LogEvent
    incident: Incident | None = None

@app.get("/health")
def health_check() -> dict:
    return {"status": "healthy", "active_incidents": len(detector.get_active_incidents())}

@app.post("/ingest/event", response_model=IngestResponse)
def ingest_structured_event(event: LogEvent) -> IngestResponse:
    store.insert_event(event)
    incident = detector.process_event(event)
    if incident:
        store.upsert_incident(incident)
    return IngestResponse(accepted=True, event=event, incident=incident)

@app.post("/ingest/raw", response_model=IngestResponse)
def ingest_raw_log(payload: RawLogPayload) -> IngestResponse:
    try:
        event = parse_log_line(payload.line, default_service=payload.default_service)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse log line: {exc}") from exc

    store.insert_event(event)
    incident = detector.process_event(event)
    if incident:
        store.upsert_incident(incident)
    return IngestResponse(accepted=True, event=event, incident=incident)

@app.post("/simulate/{scenario}")
def trigger_simulation(scenario: str) -> dict:
    if scenario not in ("db_cascade", "latency_spike"):
        raise HTTPException(status_code=400, detail="Scenario must be 'db_cascade' or 'latency_spike'")

    events = generate_chaos_scenario(scenario=scenario)
    triggered: dict[str, Incident] = {}
    for ev in events:
        store.insert_event(ev)
        inc = detector.process_event(ev)
        if inc:
            store.upsert_incident(inc)
            triggered[inc.incident_id] = inc

    return {
        "scenario": scenario,
        "events_processed": len(events),
        "incidents_triggered": len(triggered),
        "incidents": [i.model_dump() for i in triggered.values()],
    }

@app.get("/metrics", response_model=list[WindowMetrics])
def get_live_window_metrics() -> list[WindowMetrics]:
    return detector.get_all_metrics()

@app.get("/incidents")
def list_incidents(limit: int = 20) -> list[dict]:
    return store.fetch_incidents(limit=limit)

@app.get("/summary")
def get_duckdb_summary() -> list[dict]:
    return store.fetch_service_summary()