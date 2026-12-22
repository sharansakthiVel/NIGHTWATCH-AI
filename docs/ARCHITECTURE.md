# NIGHTWATCH AI — System Architecture

## High-Level Data Flow

```text
CSV Upload / Synthetic Dataset / REST API
                │
                ▼
      csv_loader.py (UTF-8, size <= 5 MB, schema & timestamp normalization)
                │
                ▼
      database.py (SQLite: login_events, security_alerts, security_incidents, simulation_sessions)
                │
                ▼
      detection.py
        ├── detect_brute_force()    ── 5+ failed / 10 min rolling window
        ├── detect_geo_anomalies()  ── Haversine >= 3,000 km / 60 min (success only)
        └── detect_unusual_hours()  ── 01:00–04:00 inclusive (success only)
                │
                ▼
      correlation.py (Same-user clustering within 24h, diversity + volume bonus scoring)
                │
                ▼
      FastAPI REST APIs (main.py) ──► React + Vite Dark SOC Dashboard
```

## Database Schema (SQLite -> PostgreSQL Ready)

- `login_events` — Stores normalized authentication events with unique `event_uid` deduplication.
- `security_alerts` — Stores alert metadata, JSON evidence arrays, transparent `score_breakdown`, and safe recommended actions.
- `security_incidents` — Stores correlated incident timelines, preserved evidence, analyst triage status (`open`, `investigating`, `resolved`, `false_positive`), and notes preserved across detection re-runs.
- `simulation_sessions` — Persists Live Attack Replay progress, speed, processed events, live alerts, and emerging incidents.

## Key REST Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| GET | `/` | Root status check (preserved) |
| GET | `/health` | Health & DB counts (preserved) |
| GET | `/api/config` | Active detection thresholds & known cities |
| GET / POST | `/api/events` | Query or ingest login events |
| POST | `/api/upload/csv` | Validate and import CSV login records |
| POST | `/api/dataset/reset-sample` | Reload synthetic sample dataset |
| POST | `/api/detect/run` | Execute all 3 rules & correlate incidents |
| GET | `/api/alerts`, `/api/alerts/{id}` | Filterable, sortable explainable alerts |
| GET / PATCH | `/api/incidents`, `/api/incidents/{id}` | Correlated incidents & triage updates |
| GET | `/api/stats/dashboard` | KPIs, hourly/daily charts, cities, departments |
| GET / POST | `/api/replay/{state,start,pause,reset,step}` | Live Attack Replay simulation controls |
