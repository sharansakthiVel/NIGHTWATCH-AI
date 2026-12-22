"""NIGHTWATCH AI — FastAPI Backend Entrypoint.

Preserves existing `/` and `/health` endpoints while exposing modular REST APIs
for login ingestion, CSV upload, threat detection, incident correlation,
explainable alerts, live attack replay, and SOC dashboard analytics.
"""

from collections import Counter, defaultdict
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from . import config
from .correlation import correlate_incidents
from .csv_loader import load_csv_file, normalize_status, normalize_timestamp, parse_login_csv_bytes
from .database import Database
from .detection import run_all_detections
from .geo import list_known_cities
from .models import (
    DetectionRunRequest,
    IncidentStatusUpdate,
    LoginEventCreate,
    ReplayStartRequest,
    ReplayStepRequest,
)
from .replay import ReplayManager

# Shared database and replay manager instances
db = Database()
replay_manager = ReplayManager(db)


def _execute_detection_pipeline(
    params: Optional[DetectionRunRequest] = None,
) -> dict[str, Any]:
    """Run all three detection rules + incident correlation over stored login events."""
    events = db.get_events(order="asc")
    result = run_all_detections(
        events,
        brute_force_threshold=(
            params.brute_force_threshold
            if params and params.brute_force_threshold is not None
            else config.BRUTE_FORCE_THRESHOLD
        ),
        brute_force_window_minutes=(
            params.brute_force_window_minutes
            if params and params.brute_force_window_minutes is not None
            else config.BRUTE_FORCE_WINDOW_MINUTES
        ),
        geo_distance_threshold_km=(
            params.geo_distance_threshold_km
            if params and params.geo_distance_threshold_km is not None
            else config.GEO_DISTANCE_THRESHOLD_KM
        ),
        geo_time_window_minutes=(
            params.geo_time_window_minutes
            if params and params.geo_time_window_minutes is not None
            else config.GEO_TIME_WINDOW_MINUTES
        ),
        unusual_hour_start=(
            params.unusual_hour_start
            if params and params.unusual_hour_start is not None
            else config.UNUSUAL_HOUR_START
        ),
        unusual_hour_end=(
            params.unusual_hour_end
            if params and params.unusual_hour_end is not None
            else config.UNUSUAL_HOUR_END
        ),
    )

    corr_window = (
        params.correlation_window_hours
        if params and params.correlation_window_hours is not None
        else config.CORRELATION_WINDOW_HOURS
    )
    incidents = correlate_incidents(result["alerts"], window_hours=corr_window)

    db.save_alerts(result["alerts"], replace=True)
    db.save_incidents(incidents, replace=True)

    return {
        "summary": result["summary"],
        "config_used": {
            **result["config_used"],
            "correlation_window_hours": corr_window,
        },
        "alerts_saved": len(result["alerts"]),
        "incidents_correlated": len(incidents),
    }


def _ensure_seeded() -> None:
    """Seed synthetic sample dataset on first launch without overwriting existing data."""
    if db.count_events() > 0:
        # Ensure alerts/incidents are computed if DB had events only
        if not db.get_alerts():
            _execute_detection_pipeline()
        return

    if config.SAMPLE_CSV_PATH.exists():
        parsed = load_csv_file(config.SAMPLE_CSV_PATH, source="sample_dataset")
        db.insert_events(parsed["events"], replace_existing=False)
        _execute_detection_pipeline()


@asynccontextmanager
async def lifespan(_: FastAPI):
    _ensure_seeded()
    yield


app = FastAPI(
    title="NIGHTWATCH AI",
    description="Intelligent Login Threat Detection and Security Monitoring System (Synthetic Simulation)",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------- Existing Preserved Endpoints ----------


@app.get("/")
def home():
    return {
        "status": "online",
        "project": "NIGHTWATCH AI",
        "message": "Security monitoring system is running",
        "version": "2.0.0",
        "simulation_notice": "Uses synthetic login data for security monitoring demonstration only.",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "database": "connected",
        "events_count": db.count_events(),
        "alerts_count": len(db.get_alerts()),
        "incidents_count": len(db.get_incidents()),
    }


# ---------- Configuration & Metadata ----------


@app.get("/api/config")
def get_detection_config():
    return {
        "brute_force_threshold": config.BRUTE_FORCE_THRESHOLD,
        "brute_force_window_minutes": config.BRUTE_FORCE_WINDOW_MINUTES,
        "geo_distance_threshold_km": config.GEO_DISTANCE_THRESHOLD_KM,
        "geo_time_window_minutes": config.GEO_TIME_WINDOW_MINUTES,
        "unusual_hour_start": config.UNUSUAL_HOUR_START,
        "unusual_hour_end": config.UNUSUAL_HOUR_END,
        "correlation_window_hours": config.CORRELATION_WINDOW_HOURS,
        "max_upload_size_mb": round(config.MAX_UPLOAD_SIZE_BYTES / (1024 * 1024), 1),
        "known_cities_count": len(list_known_cities()),
        "known_cities": list_known_cities(),
        "simulation_notice": "All login records and replay scenarios use fictional synthetic data.",
    }


# ---------- Login Events & CSV Upload ----------


@app.get("/api/events")
def list_events(
    user: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    city: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    order: str = Query(default="desc", pattern="^(asc|desc)$"),
):
    events = db.get_events(
        user=user,
        status=status,
        city=city,
        search=search,
        limit=limit,
        offset=offset,
        order=order,
    )
    total = db.count_events()
    return {
        "total": total,
        "returned": len(events),
        "limit": limit,
        "offset": offset,
        "events": events,
    }


@app.post("/api/events", status_code=201)
def create_event(payload: LoginEventCreate):
    try:
        ts = normalize_timestamp(payload.timestamp)
        status = normalize_status(payload.status)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    event = payload.model_dump()
    event["timestamp"] = ts
    event["status"] = status
    result = db.insert_events([event], replace_existing=False)
    detection_summary = _execute_detection_pipeline()
    return {
        "status": "ok",
        "inserted": result["inserted"],
        "duplicates": result["duplicates"],
        "detection": detection_summary,
    }


@app.post("/api/upload/csv")
async def upload_csv(
    file: UploadFile = File(...),
    replace_existing: bool = Query(default=False),
):
    filename = file.filename or ""
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=400,
            detail="Only UTF-8 .csv files are accepted.",
        )

    raw_bytes = await file.read()
    try:
        parsed = parse_login_csv_bytes(raw_bytes, source=f"csv:{filename}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if parsed["valid_rows"] == 0:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "No valid login rows found in uploaded CSV.",
                "errors": parsed["errors"][:25],
            },
        )

    db_result = db.insert_events(parsed["events"], replace_existing=replace_existing)
    detection_summary = _execute_detection_pipeline()

    return {
        "status": "ok",
        "filename": filename,
        "replace_existing": replace_existing,
        "total_rows": parsed["total_rows"],
        "valid_rows": parsed["valid_rows"],
        "rejected_rows": parsed["rejected_rows"],
        "inserted": db_result["inserted"],
        "duplicates": db_result["duplicates"],
        "warnings": parsed["warnings"],
        "errors": parsed["errors"][:25],
        "detection": detection_summary,
    }


@app.post("/api/dataset/reset-sample")
def reset_sample_dataset():
    if not config.SAMPLE_CSV_PATH.exists():
        raise HTTPException(status_code=404, detail="Sample dataset file not found.")
    parsed = load_csv_file(config.SAMPLE_CSV_PATH, source="sample_dataset")
    db_result = db.insert_events(parsed["events"], replace_existing=True)
    detection_summary = _execute_detection_pipeline()
    replay_manager.reset()
    return {
        "status": "ok",
        "message": "Sample synthetic dataset reloaded and analyzed.",
        "inserted": db_result["inserted"],
        "detection": detection_summary,
    }


# ---------- Detection Engine ----------


@app.post("/api/detect/run")
def run_detection(params: Optional[DetectionRunRequest] = None):
    summary = _execute_detection_pipeline(params)
    return {
        "status": "ok",
        "message": "Detection and incident correlation completed.",
        **summary,
    }


# ---------- Security Alerts ----------


@app.get("/api/alerts")
def list_alerts(
    user: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    rule_code: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    sort_by: str = Query(default="risk_score", pattern="^(time|risk_score|severity|user|type)$"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
):
    alerts = db.get_alerts(
        user=user,
        severity=severity,
        rule_code=rule_code,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
    )
    return {
        "total": len(alerts),
        "alerts": alerts,
    }


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    alert = db.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert '{alert_id}' not found.")
    return alert


# ---------- Security Incidents (Correlation) ----------


@app.get("/api/incidents")
def list_incidents(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    user: Optional[str] = Query(default=None),
):
    incidents = db.get_incidents(severity=severity, status=status, user=user)
    return {
        "total": len(incidents),
        "incidents": incidents,
    }


@app.get("/api/incidents/{incident_id}")
def get_incident(incident_id: str):
    incident = db.get_incident_by_id(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    linked_alerts = [
        a for aid in incident["alert_ids"] if (a := db.get_alert_by_id(aid)) is not None
    ]
    return {
        **incident,
        "linked_alerts": linked_alerts,
    }


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: str, payload: IncidentStatusUpdate):
    updated = db.update_incident_status(
        incident_id=incident_id,
        status=payload.status,
        analyst_note=payload.analyst_note,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
    return updated


# ---------- Dashboard Statistics & Analytics ----------


@app.get("/api/stats/dashboard")
def dashboard_stats():
    events = db.get_events(order="asc")
    alerts = db.get_alerts(sort_by="risk_score", sort_order="desc")
    incidents = db.get_incidents()

    total_events = len(events)
    failed_events = sum(1 for e in events if e["status"] == "failed")
    success_events = total_events - failed_events
    failure_rate = round((failed_events / total_events) * 100, 1) if total_events else 0.0

    severity_counts = Counter(a["severity"] for a in alerts)
    rule_counts = Counter(a["type"] for a in alerts)
    incident_status_counts = Counter(i["status"] for i in incidents)

    # Hourly login activity (0..23)
    hourly_map: dict[int, dict[str, int]] = {
        h: {"hour": h, "label": f"{h:02d}:00", "success": 0, "failed": 0, "alerts": 0}
        for h in range(24)
    }
    daily_map: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"date": "", "success": 0, "failed": 0, "alerts": 0}
    )
    city_counts = Counter()
    user_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "user": "",
            "total_logins": 0,
            "failed_logins": 0,
            "alert_count": 0,
            "max_risk_score": 0,
            "department": "General",
        }
    )
    dept_failed = Counter()
    dept_total = Counter()

    for ev in events:
        ts = ev["timestamp"]
        try:
            hour = int(ts[11:13])
            date_key = ts[:10]
        except (ValueError, IndexError):
            hour = 0
            date_key = "unknown"

        status = ev["status"]
        hourly_map[hour][status if status in {"success", "failed"} else "failed"] += 1
        daily_map[date_key]["date"] = date_key
        daily_map[date_key][status if status in {"success", "failed"} else "failed"] += 1

        city_counts[ev.get("city") or "Unknown"] += 1
        dept = ev.get("department") or "General"
        dept_total[dept] += 1
        if status == "failed":
            dept_failed[dept] += 1

        u = ev["user"]
        user_stats[u]["user"] = u
        user_stats[u]["department"] = dept
        user_stats[u]["total_logins"] += 1
        if status == "failed":
            user_stats[u]["failed_logins"] += 1

    for a in alerts:
        ts = a["time"]
        try:
            hour = int(ts[11:13])
            date_key = ts[:10]
        except (ValueError, IndexError):
            hour = 0
            date_key = "unknown"
        hourly_map[hour]["alerts"] += 1
        daily_map[date_key]["date"] = date_key
        daily_map[date_key]["alerts"] += 1

        u = a["user"]
        user_stats[u]["user"] = u
        user_stats[u]["alert_count"] += 1
        user_stats[u]["max_risk_score"] = max(
            user_stats[u]["max_risk_score"], int(a.get("risk_score", 0))
        )

    riskiest_users = sorted(
        user_stats.values(),
        key=lambda u: (u["max_risk_score"], u["alert_count"], u["failed_logins"]),
        reverse=True,
    )[:8]

    top_cities = [
        {"city": city, "count": count}
        for city, count in city_counts.most_common(10)
    ]

    department_breakdown = sorted(
        [
            {
                "department": dept,
                "total": dept_total[dept],
                "failed": dept_failed[dept],
                "failure_rate": round((dept_failed[dept] / dept_total[dept]) * 100, 1),
            }
            for dept in dept_total
        ],
        key=lambda d: d["total"],
        reverse=True,
    )

    critical_count = severity_counts.get("CRITICAL", 0)
    high_count = severity_counts.get("HIGH", 0)
    medium_count = severity_counts.get("MEDIUM", 0)
    low_count = severity_counts.get("LOW", 0)

    return {
        "kpis": {
            "total_events": total_events,
            "success_events": success_events,
            "failed_events": failed_events,
            "failure_rate": failure_rate,
            "total_alerts": len(alerts),
            "critical_alerts": critical_count,
            "high_alerts": high_count,
            "critical_and_high_alerts": critical_count + high_count,
            "medium_alerts": medium_count,
            "low_alerts": low_count,
            "total_incidents": len(incidents),
            "open_incidents": incident_status_counts.get("open", 0),
            "multi_vector_incidents": sum(1 for i in incidents if len(i["rule_types"]) > 1),
            "unique_users": len(user_stats),
            "unique_cities": len(city_counts),
        },
        "threat_distribution": [
            {"name": "Brute Force Attack", "code": "BRUTE_FORCE", "count": rule_counts.get("Brute Force Attack", 0)},
            {"name": "Geographical Anomaly", "code": "GEO_ANOMALY", "count": rule_counts.get("Geographical Anomaly", 0)},
            {"name": "Unusual Hours Login", "code": "UNUSUAL_HOURS", "count": rule_counts.get("Unusual Hours Login", 0)},
        ],
        "severity_distribution": [
            {"severity": "CRITICAL", "count": critical_count},
            {"severity": "HIGH", "count": high_count},
            {"severity": "MEDIUM", "count": medium_count},
            {"severity": "LOW", "count": low_count},
        ],
        "hourly_activity": [hourly_map[h] for h in range(24)],
        "daily_activity": sorted(daily_map.values(), key=lambda d: d["date"]),
        "top_cities": top_cities,
        "riskiest_users": riskiest_users,
        "department_breakdown": department_breakdown,
        "recent_incidents": incidents[:5],
        "latest_alerts": alerts[:6],
        "simulation_notice": "Synthetic dataset for hackathon security monitoring demonstration.",
    }


# ---------- Live Attack Replay APIs ----------


@app.get("/api/replay/state")
def replay_state():
    return replay_manager.get_state()


@app.post("/api/replay/start")
def replay_start(payload: Optional[ReplayStartRequest] = None):
    speed_ms = payload.speed_ms if payload else None
    return replay_manager.start(speed_ms=speed_ms)


@app.post("/api/replay/pause")
def replay_pause():
    return replay_manager.pause()


@app.post("/api/replay/reset")
def replay_reset():
    return replay_manager.reset()


@app.post("/api/replay/step")
def replay_step(payload: Optional[ReplayStepRequest] = None):
    steps = payload.steps if payload else 1
    return replay_manager.step(steps=steps)
