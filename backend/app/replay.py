"""Live Attack Replay simulation manager for NIGHTWATCH AI.

Processes synthetic login events progressively so judges and analysts can
watch detection rules fire and incident correlations emerge in real time.
"""

from datetime import datetime, timezone
from typing import Any, Optional

from . import config
from .correlation import correlate_incidents
from .database import Database
from .detection import run_all_detections


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ReplayManager:
    """Manages replay simulation state backed by SQLite."""

    SESSION_ID = "default"

    def __init__(self, db: Database):
        self.db = db
        self.status: str = "idle"  # idle | running | paused | completed
        self.current_index: int = 0
        self.speed_ms: int = 900
        self.started_at: Optional[str] = None
        self.processed_events: list[dict[str, Any]] = []
        self.alerts: list[dict[str, Any]] = []
        self.incidents: list[dict[str, Any]] = []
        self._source_events: list[dict[str, Any]] = []
        self._restore_if_present()

    def _restore_if_present(self) -> None:
        saved = self.db.load_simulation_state(self.SESSION_ID)
        if not saved:
            return
        self.status = saved["status"]
        self.current_index = saved["current_index"]
        self.speed_ms = saved["speed_ms"]
        self.started_at = saved["started_at"]
        self.processed_events = saved["processed_events"]
        self.alerts = saved["alerts"]
        self.incidents = saved["incidents"]
        # Avoid leaving a stale "running" status across server restarts
        if self.status == "running":
            self.status = "paused"

    def _get_source_events(self) -> list[dict[str, Any]]:
        return self.db.get_events(order="asc")

    def _persist(self, total_events: int) -> None:
        self.db.save_simulation_state(
            {
                "session_id": self.SESSION_ID,
                "status": self.status,
                "current_index": self.current_index,
                "total_events": total_events,
                "speed_ms": self.speed_ms,
                "processed_events": self.processed_events,
                "alerts": self.alerts,
                "incidents": self.incidents,
                "started_at": self.started_at,
            }
        )

    def get_state(self) -> dict[str, Any]:
        source = self._get_source_events()
        total = len(source)
        progress = round((self.current_index / total) * 100, 1) if total > 0 else 0.0

        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for a in self.alerts:
            sev = a.get("severity", "LOW")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        failed_count = sum(1 for e in self.processed_events if e.get("status") == "failed")
        success_count = sum(1 for e in self.processed_events if e.get("status") == "success")

        return {
            "session_id": self.SESSION_ID,
            "is_simulated": True,
            "status": self.status,
            "current_index": self.current_index,
            "total_events": total,
            "progress_percent": progress,
            "speed_ms": self.speed_ms,
            "started_at": self.started_at,
            "stats": {
                "processed_count": len(self.processed_events),
                "success_count": success_count,
                "failed_count": failed_count,
                "alert_count": len(self.alerts),
                "incident_count": len(self.incidents),
                "severity_counts": severity_counts,
            },
            "recent_events": list(reversed(self.processed_events[-40:])),
            "alerts": self.alerts,
            "incidents": self.incidents,
        }

    def start(self, speed_ms: Optional[int] = None) -> dict[str, Any]:
        source = self._get_source_events()
        if speed_ms is not None:
            self.speed_ms = int(speed_ms)
        if self.status == "completed" or self.current_index >= len(source):
            self.current_index = 0
            self.processed_events = []
            self.alerts = []
            self.incidents = []
        if not self.started_at or self.current_index == 0:
            self.started_at = _utc_now_iso()
        self.status = "running" if source else "completed"
        self._persist(len(source))
        return self.get_state()

    def pause(self) -> dict[str, Any]:
        source = self._get_source_events()
        if self.status == "running":
            self.status = "paused"
        self._persist(len(source))
        return self.get_state()

    def reset(self) -> dict[str, Any]:
        source = self._get_source_events()
        self.status = "idle"
        self.current_index = 0
        self.started_at = None
        self.processed_events = []
        self.alerts = []
        self.incidents = []
        self._persist(len(source))
        return self.get_state()

    def step(self, steps: int = 1) -> dict[str, Any]:
        source = self._get_source_events()
        total = len(source)
        if total == 0:
            self.status = "completed"
            self._persist(0)
            return self.get_state()

        if self.current_index >= total:
            self.status = "completed"
            self._persist(total)
            return self.get_state()

        prev_alert_ids = {a["alert_id"] for a in self.alerts}
        end_idx = min(total, self.current_index + max(1, steps))
        newly_processed = source[self.current_index:end_idx]

        if self.started_at is None:
            self.started_at = _utc_now_iso()

        self.processed_events.extend(newly_processed)
        self.current_index = end_idx

        detection_result = run_all_detections(
            self.processed_events,
            brute_force_threshold=config.BRUTE_FORCE_THRESHOLD,
            brute_force_window_minutes=config.BRUTE_FORCE_WINDOW_MINUTES,
            geo_distance_threshold_km=config.GEO_DISTANCE_THRESHOLD_KM,
            geo_time_window_minutes=config.GEO_TIME_WINDOW_MINUTES,
            unusual_hour_start=config.UNUSUAL_HOUR_START,
            unusual_hour_end=config.UNUSUAL_HOUR_END,
        )
        self.alerts = detection_result["alerts"]
        self.incidents = correlate_incidents(
            self.alerts, window_hours=config.CORRELATION_WINDOW_HOURS
        )

        new_alerts = [a for a in self.alerts if a["alert_id"] not in prev_alert_ids]

        if self.current_index >= total:
            self.status = "completed"

        self._persist(total)
        state = self.get_state()
        state["newly_processed_events"] = newly_processed
        state["newly_triggered_alerts"] = new_alerts
        return state
