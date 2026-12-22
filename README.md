# NIGHTWATCH AI

**Intelligent Login Threat Detection and Security Monitoring System**

NIGHTWATCH AI is a hackathon-ready cybersecurity operations center (SOC) prototype that analyzes synthetic employee authentication logs, detects suspicious login behavior using three mandatory rules, correlates multi-alert incidents, and lets administrators investigate alerts transparently with live attack replay.

> **Simulation Notice:** All data, accounts, IPs, and replay scenarios use **fictional synthetic data** for demonstration only. NIGHTWATCH AI performs no real penetration testing and executes no destructive account actions.

---

## Core Detection Rules

| Rule | Logic | Default Threshold |
| :--- | :--- | :--- |
| **A. Brute Force Attack** | Rolling per-user failed login burst detection with deduplication & evidence capture | 5+ failed attempts within 10 minutes |
| **B. Geographical Anomaly** | Haversine great-circle distance across 50+ city coordinates; unknown cities safely ignored; successful logins only | >= 3,000 km within 60 minutes |
| **C. Unusual Hours Login** | Flags successful overnight sign-ins only (failed attempts excluded) | 01:00:00 – 04:00:00 inclusive |

## Key Innovations

1. **Intelligent Incident Correlation** — Groups related alerts per user within a 24-hour window into unified timelines with transparent multi-vector risk scoring and preserved evidence (without falsely claiming confirmed compromise).
2. **Live Attack Replay** — Interactive playback console (`Start / Pause / Step / Reset / Speed`) streaming synthetic events directly through the detection and correlation engines in real time.
3. **Explainable Threat Intelligence** — Every alert answers *what happened*, *why it was flagged*, *supporting evidence*, *transparent score breakdown (0–100)*, and *safe recommended investigation steps*.

---

## Quick Start (Local Development)

### 1. Backend (FastAPI + SQLite on port 8000)

```powershell
cd backend
..\.venv\Scripts\uvicorn app.main:app --reload --port 8000
```

- Auto-seeds `backend/data/sample_logins.csv` into SQLite (`backend/data/nightwatch.db`) on first boot.
- Interactive API docs: `http://127.0.0.1:8000/docs`
- Root check: `http://127.0.0.1:8000/`
- Health check: `http://127.0.0.1:8000/health`

### 2. Frontend (React + Vite on port 5173)

```powershell
cd frontend
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.

### 3. Running Tests

```powershell
# Preserved original smoke test
.\.venv\Scripts\python.exe backend\app\test_detection.py

# Full 21-test backend suite
cd backend
..\.venv\Scripts\python.exe -m unittest app.test_suite -v
```

---

## Project Structure

```text
NIGHTWATCH AI/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI routes, CORS, lifespan auto-seeding
│   │   ├── config.py          # Environment-driven thresholds & security limits
│   │   ├── geo.py             # City coordinates catalog & Haversine formula
│   │   ├── models.py          # Pydantic request/response schemas
│   │   ├── database.py        # SQLite repository (ready for PostgreSQL swap)
│   │   ├── csv_loader.py      # Strict CSV parsing, size limits, validation
│   │   ├── detection.py       # Brute force, geo anomaly, unusual hours + scoring
│   │   ├── correlation.py     # Intelligent incident correlation engine
│   │   ├── replay.py          # Live Attack Replay state manager
│   │   ├── test_detection.py  # Preserved original smoke test
│   │   └── test_suite.py      # 21-test unit & integration suite
│   ├── data/
│   │   └── sample_logins.csv  # Fictional company login dataset (positive + negative cases)
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── App.jsx            # Shell, navigation, health check, toast & drawer
│   │   ├── api.js             # REST API client
│   │   ├── index.css          # Dark SOC theme design system
│   │   ├── components/        # Icons, Badges, SVG Charts, AlertDrawer
│   │   └── views/             # Overview, Alerts, Incidents, Replay, Activity, Analytics
│   ├── vite.config.js         # Local proxy to port 8000
│   └── .env.example
└── docs/
    ├── ARCHITECTURE.md
    └── DEPLOYMENT.md
```
