# 🛡️ Sentinel-Stream — Real-Time Log Anomaly & Incident Correlation Engine

A Python-based observability and telemetry engine that ingests multi-format application logs, computes rolling sliding-window performance metrics, detects statistical latency spikes and error bursts, correlates cascading failures across a service dependency graph, and persists analytical telemetry in **DuckDB**.

---

## 📸 Console Telemetry Preview

![Sentinel-Stream Interactive CLI Menu](docs/cli-menu.png)
*Interactive terminal console for running baseline traffic, chaos simulations, custom log ingestion, and DuckDB telemetry queries.*

![Database Outage Cascade Correlation](docs/db-cascade.png)
*Automated root-cause attribution linking downstream `payments-api` and `api-gateway` errors back to an upstream `postgres-db` outage (`UPSTREAM_CASCADE`).*

![Auth Service Latency Z-Score Spike](docs/latency-spike.png)
*Rolling 60-second sliding-window latency baseline detecting a Z-score spike (`LATENCY_SPIKE`) before error rates climb.*

![DuckDB Historical Telemetry Summary](docs/duckdb-summary.png)
*Persisted incident timelines and service-level latency/error aggregations queried from DuckDB.*

---

## ✨ Key Features

* **Multi-Format Log Normalization (`parser.py`):** Parses structured JSON, Nginx/HTTP combined access logs, `key=value` pairs, and unstructured text into a unified `LogEvent` Pydantic model.
* **Sliding-Window Statistical Anomaly Detection (`detector.py`):** Maintains a time-evicting `deque` per service (`60s` default window) to calculate error rates, `P95` latencies, and rolling Z-scores against each service's baseline distribution.
* **Dependency-Graph Root-Cause Correlation:** Walks an upstream service dependency graph (`api-gateway -> payments-api / auth-service -> postgres-db / redis-cache`) to group cascading failures under their true upstream root cause and auto-resolve incidents once error rates normalize.
* **DuckDB Analytical Store (`storage.py`):** Persists raw log events and upserts correlated incident lifecycles (`OPEN -> RESOLVED`) for fast historical SQL queries.
* **FastAPI Ingestion & Query Server (`api.py`):** Exposes `/ingest/raw`, `/ingest/event`, `/simulate/{scenario}`, `/metrics`, `/incidents`, and `/summary` REST endpoints.
* **Interactive CLI & Chaos Simulator (`cli.py` + `simulator.py`):** Simulates healthy baseline traffic, database outage cascades, and latency spikes directly from a `rich` terminal console.

---

## 🗺️ Active Development Roadmap

* [ ] **Async File Tailer & Log Rotation Watcher:** Stream live lines from local `.log` files (`asyncio` + file offset tracking) into the ingestion queue.
* [ ] **Query DSL & Filter Engine:** Add a lightweight filter expression parser (e.g., `service:payments-api AND status>=500 AND latency>300`) for interactive log search.
* [ ] **Exponentially Weighted Moving Average (EWMA) Detector:** Add adaptive EWMA thresholding alongside rolling Z-scores for seasonal traffic patterns.
* [ ] **Parquet Cold-Storage Archiving:** Export aged DuckDB partitions into compressed `.parquet` files for long-term analytical retention.

---

## 📂 Project Structure

```text
sentinel-stream/
├── docs/                       # Console telemetry screenshots
├── pyproject.toml              # Package & pytest configuration
├── requirements.txt            # Python dependencies (fastapi, duckdb, pydantic, rich, pytest)
├── src/sentinel_stream/
│   ├── __init__.py
│   ├── models.py               # Pydantic schemas (LogEvent, WindowMetrics, Incident)
│   ├── parser.py               # Multi-format log parser (JSON, Nginx, key=value)
│   ├── detector.py             # Sliding-window Z-score detector & dependency correlator
│   ├── storage.py              # DuckDB analytical persistence & SQL summaries
│   ├── simulator.py            # Healthy traffic & chaos outage generator
│   ├── api.py                  # FastAPI ingestion & telemetry endpoints
│   └── cli.py                  # Interactive Rich CLI & simulation runner
└── tests/
    └── test_engine.py          # Unit tests for parsing, Z-score detection, correlation & DuckDB
```

---

## 🚀 Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Launch interactive console
python -m sentinel_stream.cli

# Or run a CLI chaos simulation directly
python -m sentinel_stream.cli simulate --scenario db_cascade

# Or start the FastAPI ingestion server
python -m sentinel_stream.cli serve
```

---

## 🧪 Running Tests
```bash
pytest -v
```
