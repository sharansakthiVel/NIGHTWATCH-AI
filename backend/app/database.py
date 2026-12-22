"""SQLite persistence layer for NIGHTWATCH AI.

Designed as a clean repository module so a PostgreSQL adapter can replace
SQLite later without changing detection, correlation, or API route logic.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Generator, Optional

from . import config


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _parse_json_field(value: Optional[str], default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default


class Database:
    """Thread-safe SQLite database repository for login events, alerts, incidents, and replay sessions."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path else config.DATABASE_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS login_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_uid TEXT UNIQUE,
                    user TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    status TEXT NOT NULL,
                    ip_address TEXT DEFAULT '0.0.0.0',
                    city TEXT DEFAULT 'Unknown',
                    country TEXT DEFAULT 'Unknown',
                    device TEXT DEFAULT 'Unknown',
                    department TEXT DEFAULT 'General',
                    auth_method TEXT DEFAULT 'Password',
                    source TEXT DEFAULT 'dataset',
                    is_simulated INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_login_events_user
                    ON login_events (user);
                CREATE INDEX IF NOT EXISTS idx_login_events_timestamp
                    ON login_events (timestamp);
                CREATE INDEX IF NOT EXISTS idx_login_events_status
                    ON login_events (status);

                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_code TEXT NOT NULL,
                    type TEXT NOT NULL,
                    user TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    time TEXT NOT NULL,
                    window_start TEXT,
                    window_end TEXT,
                    reason TEXT NOT NULL,
                    what_happened TEXT NOT NULL,
                    why_flagged TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    score_breakdown_json TEXT NOT NULL,
                    recommended_actions_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 1,
                    detected_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_user
                    ON security_alerts (user);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity
                    ON security_alerts (severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_rule
                    ON security_alerts (rule_code);

                CREATE TABLE IF NOT EXISTS security_incidents (
                    incident_id TEXT PRIMARY KEY,
                    user TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    alert_count INTEGER NOT NULL,
                    rule_types_json TEXT NOT NULL,
                    alert_ids_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    correlation_reasoning TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    timeline_json TEXT NOT NULL,
                    recommended_steps_json TEXT NOT NULL,
                    analyst_note TEXT DEFAULT '',
                    is_simulated INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_user
                    ON security_incidents (user);
                CREATE INDEX IF NOT EXISTS idx_incidents_severity
                    ON security_incidents (severity);

                CREATE TABLE IF NOT EXISTS simulation_sessions (
                    session_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    current_index INTEGER NOT NULL DEFAULT 0,
                    total_events INTEGER NOT NULL DEFAULT 0,
                    speed_ms INTEGER NOT NULL DEFAULT 900,
                    processed_events_json TEXT NOT NULL DEFAULT '[]',
                    alerts_json TEXT NOT NULL DEFAULT '[]',
                    incidents_json TEXT NOT NULL DEFAULT '[]',
                    started_at TEXT,
                    updated_at TEXT NOT NULL
                );
                """
            )

    # ---------- Login Events ----------

    def count_events(self) -> int:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM login_events").fetchone()
            return int(row["cnt"]) if row else 0

    def insert_events(
        self,
        events: list[dict[str, Any]],
        replace_existing: bool = False,
    ) -> dict[str, int]:
        now = _utc_now_iso()
        inserted = 0
        duplicates = 0

        with self.connect() as conn:
            if replace_existing:
                conn.execute("DELETE FROM login_events")
                conn.execute("DELETE FROM security_alerts")
                conn.execute("DELETE FROM security_incidents")

            for ev in events:
                event_uid = ev.get("event_uid") or (
                    f"{ev['user'].strip().lower()}|{ev['timestamp']}|{ev['status'].strip().lower()}|"
                    f"{str(ev.get('city', 'Unknown')).strip().lower()}|{str(ev.get('ip_address', '0.0.0.0')).strip()}"
                )
                try:
                    conn.execute(
                        """
                        INSERT INTO login_events (
                            event_uid, user, timestamp, status, ip_address, city, country,
                            device, department, auth_method, source, is_simulated, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            event_uid,
                            ev["user"].strip(),
                            ev["timestamp"].strip(),
                            ev["status"].strip().lower(),
                            str(ev.get("ip_address") or "0.0.0.0").strip(),
                            str(ev.get("city") or "Unknown").strip(),
                            str(ev.get("country") or "Unknown").strip(),
                            str(ev.get("device") or "Unknown").strip(),
                            str(ev.get("department") or "General").strip(),
                            str(ev.get("auth_method") or "Password").strip(),
                            str(ev.get("source") or "dataset").strip(),
                            1 if ev.get("is_simulated", True) else 0,
                            now,
                        ),
                    )
                    inserted += 1
                except sqlite3.IntegrityError:
                    duplicates += 1

        return {"inserted": inserted, "duplicates": duplicates}

    def get_events(
        self,
        user: Optional[str] = None,
        status: Optional[str] = None,
        city: Optional[str] = None,
        search: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        order: str = "desc",
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []

        if user:
            clauses.append("LOWER(user) = LOWER(?)")
            params.append(user.strip())
        if status:
            clauses.append("LOWER(status) = LOWER(?)")
            params.append(status.strip())
        if city:
            clauses.append("LOWER(city) = LOWER(?)")
            params.append(city.strip())
        if search:
            like = f"%{search.strip()}%"
            clauses.append(
                "(user LIKE ? OR city LIKE ? OR country LIKE ? OR ip_address LIKE ? OR device LIKE ? OR department LIKE ?)"
            )
            params.extend([like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        direction = "ASC" if order.lower() == "asc" else "DESC"

        sql = f"SELECT * FROM login_events {where_sql} ORDER BY timestamp {direction}, id {direction}"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), int(offset)])

        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_event(r) for r in rows]

    def _row_to_event(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "event_uid": row["event_uid"],
            "user": row["user"],
            "timestamp": row["timestamp"],
            "status": row["status"],
            "ip_address": row["ip_address"],
            "city": row["city"],
            "country": row["country"],
            "device": row["device"],
            "department": row["department"],
            "auth_method": row["auth_method"],
            "source": row["source"],
            "is_simulated": bool(row["is_simulated"]),
            "created_at": row["created_at"],
        }

    # ---------- Security Alerts ----------

    def save_alerts(self, alerts: list[dict[str, Any]], replace: bool = True) -> int:
        now = _utc_now_iso()
        with self.connect() as conn:
            if replace:
                conn.execute("DELETE FROM security_alerts")

            for a in alerts:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO security_alerts (
                        alert_id, rule_code, type, user, severity, risk_score,
                        time, window_start, window_end, reason, what_happened,
                        why_flagged, evidence_json, score_breakdown_json,
                        recommended_actions_json, metadata_json, is_simulated, detected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        a["alert_id"],
                        a.get("rule_code", "UNKNOWN"),
                        a["type"],
                        a["user"],
                        a["severity"],
                        int(a.get("risk_score", 50)),
                        a["time"],
                        a.get("window_start", a["time"]),
                        a.get("window_end", a["time"]),
                        a["reason"],
                        a.get("what_happened", a["reason"]),
                        a.get("why_flagged", a["reason"]),
                        json.dumps(a.get("evidence", [])),
                        json.dumps(a.get("score_breakdown", [])),
                        json.dumps(a.get("recommended_actions", [])),
                        json.dumps(a.get("metadata", {})),
                        1 if a.get("is_simulated", True) else 0,
                        now,
                    ),
                )
        return len(alerts)

    def get_alerts(
        self,
        user: Optional[str] = None,
        severity: Optional[str] = None,
        rule_code: Optional[str] = None,
        search: Optional[str] = None,
        sort_by: str = "time",
        sort_order: str = "desc",
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []

        if user:
            clauses.append("LOWER(user) = LOWER(?)")
            params.append(user.strip())
        if severity and severity.upper() != "ALL":
            clauses.append("UPPER(severity) = UPPER(?)")
            params.append(severity.strip())
        if rule_code and rule_code.upper() != "ALL":
            clauses.append("UPPER(rule_code) = UPPER(?)")
            params.append(rule_code.strip())
        if search:
            like = f"%{search.strip()}%"
            clauses.append("(user LIKE ? OR type LIKE ? OR reason LIKE ? OR alert_id LIKE ?)")
            params.extend([like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        allowed_sort = {
            "time": "time",
            "risk_score": "risk_score",
            "severity": "risk_score",
            "user": "user",
            "type": "type",
        }
        col = allowed_sort.get(sort_by, "time")
        direction = "ASC" if sort_order.lower() == "asc" else "DESC"

        sql = f"SELECT * FROM security_alerts {where_sql} ORDER BY {col} {direction}, risk_score DESC"
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_alert(r) for r in rows]

    def get_alert_by_id(self, alert_id: str) -> Optional[dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM security_alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            return self._row_to_alert(row) if row else None

    def _row_to_alert(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "alert_id": row["alert_id"],
            "rule_code": row["rule_code"],
            "type": row["type"],
            "user": row["user"],
            "severity": row["severity"],
            "risk_score": row["risk_score"],
            "time": row["time"],
            "window_start": row["window_start"],
            "window_end": row["window_end"],
            "reason": row["reason"],
            "what_happened": row["what_happened"],
            "why_flagged": row["why_flagged"],
            "evidence": _parse_json_field(row["evidence_json"], []),
            "score_breakdown": _parse_json_field(row["score_breakdown_json"], []),
            "recommended_actions": _parse_json_field(row["recommended_actions_json"], []),
            "metadata": _parse_json_field(row["metadata_json"], {}),
            "is_simulated": bool(row["is_simulated"]),
            "detected_at": row["detected_at"],
        }

    # ---------- Security Incidents ----------

    def save_incidents(self, incidents: list[dict[str, Any]], replace: bool = True) -> int:
        now = _utc_now_iso()
        existing_notes: dict[str, tuple[str, str]] = {}

        with self.connect() as conn:
            # Preserve analyst triage status & notes across re-runs for matching incident IDs.
            rows = conn.execute(
                "SELECT incident_id, status, analyst_note FROM security_incidents"
            ).fetchall()
            for r in rows:
                existing_notes[r["incident_id"]] = (r["status"], r["analyst_note"] or "")

            if replace:
                conn.execute("DELETE FROM security_incidents")

            for inc in incidents:
                status, note = existing_notes.get(
                    inc["incident_id"], (inc.get("status", "open"), inc.get("analyst_note", ""))
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO security_incidents (
                        incident_id, user, title, severity, risk_score, status,
                        alert_count, rule_types_json, alert_ids_json, first_seen,
                        last_seen, summary, correlation_reasoning, evidence_json,
                        timeline_json, recommended_steps_json, analyst_note,
                        is_simulated, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inc["incident_id"],
                        inc["user"],
                        inc["title"],
                        inc["severity"],
                        int(inc["risk_score"]),
                        status,
                        int(inc["alert_count"]),
                        json.dumps(inc.get("rule_types", [])),
                        json.dumps(inc.get("alert_ids", [])),
                        inc["first_seen"],
                        inc["last_seen"],
                        inc["summary"],
                        inc["correlation_reasoning"],
                        json.dumps(inc.get("evidence", [])),
                        json.dumps(inc.get("timeline", [])),
                        json.dumps(inc.get("recommended_steps", [])),
                        note,
                        1 if inc.get("is_simulated", True) else 0,
                        now,
                    ),
                )
        return len(incidents)

    def get_incidents(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        user: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if severity and severity.upper() != "ALL":
            clauses.append("UPPER(severity) = UPPER(?)")
            params.append(severity.strip())
        if status and status.lower() != "all":
            clauses.append("LOWER(status) = LOWER(?)")
            params.append(status.strip())
        if user:
            clauses.append("LOWER(user) = LOWER(?)")
            params.append(user.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM security_incidents {where_sql} ORDER BY risk_score DESC, last_seen DESC"
        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_incident(r) for r in rows]

    def get_incident_by_id(self, incident_id: str) -> Optional[dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM security_incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def update_incident_status(
        self, incident_id: str, status: str, analyst_note: Optional[str] = None
    ) -> Optional[dict[str, Any]]:
        now = _utc_now_iso()
        with self.connect() as conn:
            if analyst_note is not None:
                cur = conn.execute(
                    "UPDATE security_incidents SET status = ?, analyst_note = ?, updated_at = ? WHERE incident_id = ?",
                    (status, analyst_note.strip(), now, incident_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE security_incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                    (status, now, incident_id),
                )
            if cur.rowcount == 0:
                return None
        return self.get_incident_by_id(incident_id)

    def _row_to_incident(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "incident_id": row["incident_id"],
            "user": row["user"],
            "title": row["title"],
            "severity": row["severity"],
            "risk_score": row["risk_score"],
            "status": row["status"],
            "alert_count": row["alert_count"],
            "rule_types": _parse_json_field(row["rule_types_json"], []),
            "alert_ids": _parse_json_field(row["alert_ids_json"], []),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "summary": row["summary"],
            "correlation_reasoning": row["correlation_reasoning"],
            "evidence": _parse_json_field(row["evidence_json"], []),
            "timeline": _parse_json_field(row["timeline_json"], []),
            "recommended_steps": _parse_json_field(row["recommended_steps_json"], []),
            "analyst_note": row["analyst_note"] or "",
            "is_simulated": bool(row["is_simulated"]),
            "updated_at": row["updated_at"],
        }

    # ---------- Simulation Sessions ----------

    def save_simulation_state(self, state: dict[str, Any]) -> None:
        now = _utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO simulation_sessions (
                    session_id, status, current_index, total_events, speed_ms,
                    processed_events_json, alerts_json, incidents_json, started_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    state.get("session_id", "default"),
                    state["status"],
                    int(state["current_index"]),
                    int(state["total_events"]),
                    int(state["speed_ms"]),
                    json.dumps(state.get("processed_events", [])),
                    json.dumps(state.get("alerts", [])),
                    json.dumps(state.get("incidents", [])),
                    state.get("started_at"),
                    now,
                ),
            )

    def load_simulation_state(self, session_id: str = "default") -> Optional[dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM simulation_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "session_id": row["session_id"],
                "status": row["status"],
                "current_index": row["current_index"],
                "total_events": row["total_events"],
                "speed_ms": row["speed_ms"],
                "processed_events": _parse_json_field(row["processed_events_json"], []),
                "alerts": _parse_json_field(row["alerts_json"], []),
                "incidents": _parse_json_field(row["incidents_json"], []),
                "started_at": row["started_at"],
                "updated_at": row["updated_at"],
            }
