"""Intelligent Incident Correlation Engine for NIGHTWATCH AI.

Groups related security alerts belonging to the same user within a configurable
time window into understandable incident timelines with transparent risk scoring
and non-destructive investigation guidance.

Important design principle: Multiple alerts increase investigative priority,
but never automatically assert confirmed account compromise.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any

from . import config


def _parse_iso(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _score_to_severity(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _build_title(rule_types: list[str], alert_count: int) -> str:
    if len(rule_types) >= 3:
        return "Multi-Vector Suspicious Authentication Sequence"
    if len(rule_types) == 2:
        joined = " + ".join(rule_types)
        return f"Correlated {joined}"
    if alert_count > 1:
        return f"Repeated {rule_types[0]} Activity ({alert_count} alerts)"
    return rule_types[0]


def _build_recommended_steps(rule_codes: set[str], multi_vector: bool) -> list[str]:
    steps: list[str] = []
    if multi_vector:
        steps.append(
            "Prioritize analyst triage: multiple distinct detection rules fired for the same account within the correlation window."
        )
    if "BRUTE_FORCE" in rule_codes:
        steps.append(
            "Review source IPs from failed login bursts and verify whether a successful login immediately followed."
        )
    if "GEO_ANOMALY" in rule_codes:
        steps.append(
            "Confirm with the employee whether VPN, proxy routing, or recent travel explains the distant city logins."
        )
    if "UNUSUAL_HOURS" in rule_codes:
        steps.append(
            "Validate whether overnight activity aligns with approved on-call duty or expected working hours."
        )
    steps.extend(
        [
            "Contact the account holder through an out-of-band channel before taking any account restriction.",
            "Document findings and mark this incident as Investigating, Resolved, or False Positive (no automated account deletion is performed).",
        ]
    )
    return steps


def correlate_incidents(
    alerts: list[dict[str, Any]],
    window_hours: int = config.CORRELATION_WINDOW_HOURS,
) -> list[dict[str, Any]]:
    """Cluster alerts by user and time window into structured incidents."""
    if not alerts:
        return []

    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    display_names: dict[str, str] = {}
    for alert in alerts:
        key = alert["user"].strip().lower()
        display_names.setdefault(key, alert["user"].strip())
        by_user[key].append(alert)

    window = timedelta(hours=window_hours)
    raw_clusters: list[tuple[str, list[dict[str, Any]]]] = []

    for user_key, user_alerts in by_user.items():
        user_alerts_sorted = sorted(user_alerts, key=lambda a: _parse_iso(a["time"]))
        current_cluster: list[dict[str, Any]] = []

        for alert in user_alerts_sorted:
            if not current_cluster:
                current_cluster = [alert]
                continue
            prev_dt = _parse_iso(current_cluster[-1]["time"])
            curr_dt = _parse_iso(alert["time"])
            if curr_dt - prev_dt <= window:
                current_cluster.append(alert)
            else:
                raw_clusters.append((display_names[user_key], current_cluster))
                current_cluster = [alert]

        if current_cluster:
            raw_clusters.append((display_names[user_key], current_cluster))

    incidents: list[dict[str, Any]] = []
    for user, cluster in raw_clusters:
        first_seen = min(cluster, key=lambda a: _parse_iso(a.get("window_start") or a["time"]))
        first_seen_ts = first_seen.get("window_start") or first_seen["time"]
        last_seen = max(cluster, key=lambda a: _parse_iso(a.get("window_end") or a["time"]))
        last_seen_ts = last_seen.get("window_end") or last_seen["time"]

        rule_codes = {a.get("rule_code", "UNKNOWN") for a in cluster}
        rule_types = sorted({a["type"] for a in cluster})
        alert_ids = [a["alert_id"] for a in cluster]

        # Transparent incident risk score calculation
        max_alert_score = max(int(a.get("risk_score", 40)) for a in cluster)
        diversity_bonus = (len(rule_codes) - 1) * 14
        volume_bonus = min(12, max(0, len(cluster) - len(rule_codes)) * 4)
        risk_score = min(100, max_alert_score + diversity_bonus + volume_bonus)
        severity = _score_to_severity(risk_score)

        # Deterministic incident ID based on user + first alert anchor
        digest = hashlib.sha256(
            f"{user.lower()}|{first_seen_ts}|{','.join(sorted(alert_ids))}".encode("utf-8")
        ).hexdigest()[:6].upper()
        incident_id = f"INC-{digest}"

        # Unified chronological timeline preserving original alert evidence
        timeline: list[dict[str, Any]] = []
        evidence_seen = set()
        combined_evidence: list[dict[str, Any]] = []

        for alert in cluster:
            timeline.append(
                {
                    "timestamp": alert["time"],
                    "kind": "alert",
                    "alert_id": alert["alert_id"],
                    "rule_code": alert.get("rule_code", "UNKNOWN"),
                    "type": alert["type"],
                    "severity": alert["severity"],
                    "risk_score": alert.get("risk_score", 0),
                    "summary": alert["reason"],
                    "why_flagged": alert.get("why_flagged", alert["reason"]),
                    "evidence_count": len(alert.get("evidence", [])),
                }
            )
            for ev in alert.get("evidence", []):
                ev_key = (
                    ev.get("user"),
                    ev.get("timestamp"),
                    ev.get("status"),
                    ev.get("city"),
                    ev.get("ip_address"),
                )
                if ev_key not in evidence_seen:
                    evidence_seen.add(ev_key)
                    combined_evidence.append(ev)

        timeline.sort(key=lambda item: item["timestamp"])
        combined_evidence.sort(key=lambda item: item.get("timestamp") or "")

        span_hours = round(
            (_parse_iso(last_seen_ts) - _parse_iso(first_seen_ts)).total_seconds() / 3600.0,
            2,
        )
        multi_vector = len(rule_codes) > 1

        if multi_vector:
            summary = (
                f"{len(cluster)} related security alerts across {len(rule_codes)} distinct rules "
                f"({', '.join(rule_types)}) were observed for '{user}' within {span_hours} hours. "
                f"This pattern warrants prioritized review, though it does not by itself confirm account compromise."
            )
        else:
            summary = (
                f"{len(cluster)} {rule_types[0]} alert(s) were observed for '{user}' "
                f"between {first_seen_ts} and {last_seen_ts}. Review supporting evidence to verify legitimacy."
            )

        reasoning_parts = [
            f"Grouped by matching user ('{user}') within a {window_hours}h correlation window.",
            f"Base risk score {max_alert_score} from highest-scoring alert.",
        ]
        if diversity_bonus:
            reasoning_parts.append(
                f"+{diversity_bonus} multi-rule diversity bonus ({len(rule_codes)} distinct rules triggered)."
            )
        if volume_bonus:
            reasoning_parts.append(
                f"+{volume_bonus} repeat alert volume bonus ({len(cluster)} total alerts)."
            )
        reasoning_parts.append(f"Final correlated score: {risk_score}/100 ({severity}).")

        incidents.append(
            {
                "incident_id": incident_id,
                "user": user,
                "title": _build_title(rule_types, len(cluster)),
                "severity": severity,
                "risk_score": risk_score,
                "status": "open",
                "alert_count": len(cluster),
                "rule_types": rule_types,
                "alert_ids": alert_ids,
                "first_seen": first_seen_ts,
                "last_seen": last_seen_ts,
                "summary": summary,
                "correlation_reasoning": " ".join(reasoning_parts),
                "evidence": combined_evidence,
                "timeline": timeline,
                "recommended_steps": _build_recommended_steps(rule_codes, multi_vector),
                "analyst_note": "",
                "is_simulated": any(bool(a.get("is_simulated", True)) for a in cluster),
            }
        )

    incidents.sort(key=lambda inc: (inc["risk_score"], inc["last_seen"]), reverse=True)
    return incidents
