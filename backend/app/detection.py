"""NIGHTWATCH AI Detection Engine.

Implements the three mandatory login threat detection rules plus transparent
risk scoring and explainable threat intelligence:
1. Brute-force attack detection (5+ failed logins within 10 minutes)
2. Geographical anomaly detection (successful logins >= 3,000 km apart within 1 hour)
3. Unusual-hours login detection (successful logins between 1:00 AM and 4:00 AM)

Preserves the original `detect_brute_force(logs)` interface so existing tests
continue working unchanged while enriching each alert with evidence and rationale.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Optional

try:
    from . import config
    from .geo import city_distance_km, get_city_coordinates
except ImportError:
    # Support direct execution via `python backend/app/test_detection.py`
    import config  # type: ignore
    from geo import city_distance_km, get_city_coordinates  # type: ignore


def _parse_ts(raw_ts: Any) -> Optional[datetime]:
    """Safely parse ISO-8601 timestamps into naive UTC datetime objects."""
    if not raw_ts or not isinstance(raw_ts, str):
        return None
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.replace(microsecond=0)


def _normalize_status(raw_status: Any) -> Optional[str]:
    if not raw_status or not isinstance(raw_status, str):
        return None
    val = raw_status.strip().lower()
    if val in {"success", "ok", "succeeded"}:
        return "success"
    if val in {"failed", "failure", "fail"}:
        return "failed"
    return None


def _make_alert_id(rule_code: str, user: str, anchor: str) -> str:
    digest = hashlib.sha256(
        f"{rule_code}|{user.strip().lower()}|{anchor}".encode("utf-8")
    ).hexdigest()[:10].upper()
    return f"ALT-{rule_code[:2]}-{digest}"


def _score_to_severity(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def _event_evidence(log: dict[str, Any], dt: datetime) -> dict[str, Any]:
    return {
        "event_id": log.get("id") or log.get("event_uid"),
        "user": str(log.get("user", "")).strip(),
        "timestamp": dt.isoformat(),
        "status": _normalize_status(log.get("status")) or str(log.get("status", "")).lower(),
        "ip_address": str(log.get("ip_address") or "Unknown"),
        "city": str(log.get("city") or "Unknown"),
        "country": str(log.get("country") or "Unknown"),
        "device": str(log.get("device") or "Unknown"),
        "auth_method": str(log.get("auth_method") or "Password"),
    }


def _deduplicate_parsed_events(
    logs: list[dict[str, Any]],
) -> tuple[list[tuple[datetime, dict[str, Any]]], int, int]:
    """Parse, validate, and deduplicate exact duplicate login events.

    Returns (valid_events, skipped_invalid_count, duplicate_count).
    """
    seen = set()
    valid: list[tuple[datetime, dict[str, Any]]] = []
    skipped = 0
    duplicates = 0

    for log in logs:
        if not isinstance(log, dict):
            skipped += 1
            continue
        user = str(log.get("user") or "").strip()
        status = _normalize_status(log.get("status"))
        dt = _parse_ts(log.get("timestamp"))
        if not user or not status or dt is None:
            skipped += 1
            continue

        dedup_key = (
            user.lower(),
            dt.isoformat(),
            status,
            str(log.get("city") or "Unknown").strip().lower(),
            str(log.get("ip_address") or "0.0.0.0").strip().lower(),
        )
        if dedup_key in seen:
            duplicates += 1
            continue
        seen.add(dedup_key)

        normalized_log = dict(log)
        normalized_log["user"] = user
        normalized_log["status"] = status
        valid.append((dt, normalized_log))

    valid.sort(key=lambda item: item[0])
    return valid, skipped, duplicates


def detect_brute_force(
    logs: list[dict[str, Any]],
    threshold: int = config.BRUTE_FORCE_THRESHOLD,
    window_minutes: int = config.BRUTE_FORCE_WINDOW_MINUTES,
) -> list[dict[str, Any]]:
    """Detect N or more failed login attempts by the same user within a rolling window.

    Backward-compatible with the original function signature (`detect_brute_force(logs)`).
    Emits structured explainable alerts and prevents duplicate overlapping alerts
    for the same attack burst.
    """
    alerts: list[dict[str, Any]] = []
    user_attempts: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    display_names: dict[str, str] = {}

    valid_events, _, _ = _deduplicate_parsed_events(logs)
    for dt, log in valid_events:
        if log["status"] == "failed":
            key = log["user"].lower()
            display_names.setdefault(key, log["user"])
            user_attempts[key].append((dt, log))

    window = timedelta(minutes=window_minutes)

    for user_key, attempts in user_attempts.items():
        user = display_names[user_key]
        attempts.sort(key=lambda item: item[0])
        i = 0
        n = len(attempts)

        while i < n:
            start_dt = attempts[i][0]
            j = i
            while j < n and (attempts[j][0] - start_dt) <= window:
                j += 1

            count = j - i
            if count >= threshold:
                burst = attempts[i:j]
                end_dt = burst[-1][0]
                duration_min = round((end_dt - start_dt).total_seconds() / 60.0, 1)
                distinct_ips = sorted(
                    {str(item[1].get("ip_address") or "Unknown") for item in burst}
                )
                distinct_cities = sorted(
                    {str(item[1].get("city") or "Unknown") for item in burst}
                )

                # Transparent risk scoring breakdown
                score_breakdown = [
                    {
                        "factor": "Base rule weight",
                        "points": 65,
                        "detail": f"Triggered brute-force rule ({threshold}+ failed attempts in {window_minutes}m).",
                    }
                ]
                score = 65

                extra_attempts = count - threshold
                if extra_attempts > 0:
                    pts = min(20, extra_attempts * 4)
                    score += pts
                    score_breakdown.append(
                        {
                            "factor": "Excess attempt volume",
                            "points": pts,
                            "detail": f"{count} attempts observed ({extra_attempts} above threshold).",
                        }
                    )

                if len(distinct_ips) > 1 and "Unknown" not in distinct_ips:
                    score += 10
                    score_breakdown.append(
                        {
                            "factor": "Multiple source IPs",
                            "points": 10,
                            "detail": f"Attempts originated from {len(distinct_ips)} distinct IP addresses.",
                        }
                    )

                if duration_min <= 3.0:
                    score += 8
                    score_breakdown.append(
                        {
                            "factor": "Rapid burst velocity",
                            "points": 8,
                            "detail": f"All {count} attempts occurred within {duration_min} minutes.",
                        }
                    )

                score = min(100, score)
                severity = _score_to_severity(score)
                alert_id = _make_alert_id("BF", user, f"{start_dt.isoformat()}|{count}")

                alerts.append(
                    {
                        # Original preserved fields
                        "user": user,
                        "type": "Brute Force Attack",
                        "severity": severity,
                        "time": start_dt.isoformat(),
                        "reason": (
                            f"{count} failed login attempts within {duration_min} minutes "
                            f"(threshold: {threshold} in {window_minutes} min)"
                        ),
                        # Explainable threat intelligence fields
                        "alert_id": alert_id,
                        "rule_code": "BRUTE_FORCE",
                        "risk_score": score,
                        "window_start": start_dt.isoformat(),
                        "window_end": end_dt.isoformat(),
                        "what_happened": (
                            f"Account '{user}' recorded {count} consecutive failed authentication "
                            f"attempts between {start_dt.strftime('%Y-%m-%d %H:%M:%S')} and "
                            f"{end_dt.strftime('%H:%M:%S')} ({duration_min} min span)."
                        ),
                        "why_flagged": (
                            f"Exceeded the configured threshold of {threshold} failed logins "
                            f"within a rolling {window_minutes}-minute window. Repeated rapid "
                            f"failures can indicate password guessing or automated credential stuffing, "
                            f"though legitimate user lockouts are also possible."
                        ),
                        "evidence": [_event_evidence(log, dt) for dt, log in burst],
                        "score_breakdown": score_breakdown,
                        "recommended_actions": [
                            "Verify whether the user forgot their password or recently rotated credentials.",
                            "Check source IP reputation and confirm whether the IPs belong to your office or VPN.",
                            "Review whether any successful login occurred shortly after this failed burst.",
                            "Consider enabling temporary rate-limiting or MFA prompt review (do not delete the account).",
                        ],
                        "metadata": {
                            "attempt_count": count,
                            "threshold": threshold,
                            "window_minutes": window_minutes,
                            "duration_minutes": duration_min,
                            "distinct_ips": distinct_ips,
                            "distinct_cities": distinct_cities,
                        },
                        "is_simulated": any(
                            bool(item[1].get("is_simulated", True)) for item in burst
                        ),
                    }
                )
                # Advance past the consumed burst to avoid duplicate overlapping alerts
                i = j
            else:
                i += 1

    return alerts


def detect_geo_anomalies(
    logs: list[dict[str, Any]],
    distance_threshold_km: float = config.GEO_DISTANCE_THRESHOLD_KM,
    window_minutes: int = config.GEO_TIME_WINDOW_MINUTES,
) -> list[dict[str, Any]]:
    """Detect successful logins from two geographically distant cities within a short time window.

    Uses city coordinates and the Haversine formula. Unknown cities are safely ignored.
    Failed login attempts are never evaluated by this rule.
    """
    alerts: list[dict[str, Any]] = []
    user_logins: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    display_names: dict[str, str] = {}

    valid_events, _, _ = _deduplicate_parsed_events(logs)
    for dt, log in valid_events:
        if log["status"] != "success":
            continue
        city = str(log.get("city") or "").strip()
        if get_city_coordinates(city) is None:
            continue
        key = log["user"].lower()
        display_names.setdefault(key, log["user"])
        user_logins[key].append((dt, log))

    window = timedelta(minutes=window_minutes)

    for user_key, logins in user_logins.items():
        user = display_names[user_key]
        logins.sort(key=lambda item: item[0])
        flagged_pairs: set[tuple[str, str, str]] = set()

        for i in range(len(logins)):
            dt_a, log_a = logins[i]
            city_a = str(log_a.get("city") or "").strip()

            for j in range(i + 1, len(logins)):
                dt_b, log_b = logins[j]
                elapsed = dt_b - dt_a
                if elapsed > window:
                    break

                city_b = str(log_b.get("city") or "").strip()
                if city_a.lower() == city_b.lower():
                    continue

                dist = city_distance_km(city_a, city_b)
                if dist is None or dist < distance_threshold_km:
                    continue

                pair_key = (
                    city_a.lower(),
                    city_b.lower(),
                    dt_a.strftime("%Y-%m-%dT%H"),
                )
                if pair_key in flagged_pairs:
                    continue
                flagged_pairs.add(pair_key)

                elapsed_min = round(elapsed.total_seconds() / 60.0, 1)
                speed_kmh = (
                    round(dist / max(elapsed.total_seconds() / 3600.0, 1 / 3600.0), 0)
                )

                score_breakdown = [
                    {
                        "factor": "Base rule weight",
                        "points": 72,
                        "detail": (
                            f"Two successful logins >= {distance_threshold_km:,.0f} km apart "
                            f"within {window_minutes} minutes."
                        ),
                    }
                ]
                score = 72

                if dist >= 6000:
                    score += 15
                    score_breakdown.append(
                        {
                            "factor": "Extreme distance gap",
                            "points": 15,
                            "detail": f"Cities are {dist:,.0f} km apart (cross-continental span).",
                        }
                    )
                elif dist >= 4000:
                    score += 8
                    score_breakdown.append(
                        {
                            "factor": "Large distance gap",
                            "points": 8,
                            "detail": f"Cities are {dist:,.0f} km apart.",
                        }
                    )

                if elapsed_min <= 20:
                    score += 12
                    score_breakdown.append(
                        {
                            "factor": "Near-simultaneous window",
                            "points": 12,
                            "detail": f"Logins occurred only {elapsed_min} minutes apart (~{speed_kmh:,.0f} km/h required).",
                        }
                    )
                elif elapsed_min <= 45:
                    score += 6
                    score_breakdown.append(
                        {
                            "factor": "Short elapsed interval",
                            "points": 6,
                            "detail": f"Logins occurred {elapsed_min} minutes apart (~{speed_kmh:,.0f} km/h required).",
                        }
                    )

                score = min(100, score)
                severity = _score_to_severity(score)
                alert_id = _make_alert_id(
                    "GA", user, f"{city_a}|{city_b}|{dt_a.isoformat()}|{dt_b.isoformat()}"
                )

                alerts.append(
                    {
                        "user": user,
                        "type": "Geographical Anomaly",
                        "severity": severity,
                        "time": dt_b.isoformat(),
                        "reason": (
                            f"Successful logins from {city_a} and {city_b} "
                            f"({dist:,.1f} km apart) within {elapsed_min} minutes"
                        ),
                        "alert_id": alert_id,
                        "rule_code": "GEO_ANOMALY",
                        "risk_score": score,
                        "window_start": dt_a.isoformat(),
                        "window_end": dt_b.isoformat(),
                        "what_happened": (
                            f"Account '{user}' successfully signed in from {city_a} at "
                            f"{dt_a.strftime('%Y-%m-%d %H:%M:%S')} and then from {city_b} at "
                            f"{dt_b.strftime('%H:%M:%S')} — a Haversine distance of {dist:,.1f} km "
                            f"in {elapsed_min} minutes (implied speed ~{speed_kmh:,.0f} km/h)."
                        ),
                        "why_flagged": (
                            f"Physical travel between {city_a} and {city_b} in {elapsed_min} minutes "
                            f"exceeds the {distance_threshold_km:,.0f} km / {window_minutes}-minute "
                            f"impossible-travel threshold. This pattern may reflect VPN/proxy switching, "
                            f"shared credentials, or unauthorized remote access."
                        ),
                        "evidence": [
                            _event_evidence(log_a, dt_a),
                            _event_evidence(log_b, dt_b),
                        ],
                        "score_breakdown": score_breakdown,
                        "recommended_actions": [
                            "Confirm with the user whether they used a corporate VPN, proxy, or travel gateway.",
                            "Compare device fingerprints and authentication methods (MFA vs password-only) across both logins.",
                            "Audit actions performed during the session originating from the unexpected city.",
                            "If unverified, ask the user to re-authenticate and rotate credentials through standard IT process.",
                        ],
                        "metadata": {
                            "origin_city": city_a,
                            "destination_city": city_b,
                            "distance_km": dist,
                            "threshold_km": distance_threshold_km,
                            "elapsed_minutes": elapsed_min,
                            "window_minutes": window_minutes,
                            "implied_speed_kmh": speed_kmh,
                        },
                        "is_simulated": bool(log_a.get("is_simulated", True))
                        or bool(log_b.get("is_simulated", True)),
                    }
                )

    return alerts


def _is_unusual_hour(dt: datetime, start_hour: int, end_hour: int) -> bool:
    """Check whether timestamp falls inside the unusual-hours window.

    Default window: 01:00:00 inclusive through 04:00:00 inclusive.
    Supports midnight-wrapping intervals (e.g., 23 to 4) as well.
    """
    if start_hour == end_hour:
        return False
    if start_hour < end_hour:
        if start_hour <= dt.hour < end_hour:
            return True
        if dt.hour == end_hour and dt.minute == 0 and dt.second == 0:
            return True
        return False
    # Midnight wrap-around
    return dt.hour >= start_hour or dt.hour < end_hour or (
        dt.hour == end_hour and dt.minute == 0 and dt.second == 0
    )


def detect_unusual_hours(
    logs: list[dict[str, Any]],
    start_hour: int = config.UNUSUAL_HOUR_START,
    end_hour: int = config.UNUSUAL_HOUR_END,
) -> list[dict[str, Any]]:
    """Flag every successful login occurring between start_hour:00 and end_hour:00 (default 1–4 AM).

    Failed logins are intentionally excluded by this rule.
    """
    alerts: list[dict[str, Any]] = []
    valid_events, _, _ = _deduplicate_parsed_events(logs)

    for dt, log in valid_events:
        if log["status"] != "success":
            continue
        if not _is_unusual_hour(dt, start_hour, end_hour):
            continue

        user = log["user"]
        city = str(log.get("city") or "Unknown")
        auth_method = str(log.get("auth_method") or "Password")
        time_str = dt.strftime("%H:%M:%S")

        score_breakdown = [
            {
                "factor": "Base rule weight",
                "points": 45,
                "detail": (
                    f"Successful login occurred during restricted hours "
                    f"({start_hour:02d}:00–{end_hour:02d}:00)."
                ),
            }
        ]
        score = 45

        if dt.hour in {2, 3}:
            score += 8
            score_breakdown.append(
                {
                    "factor": "Deep off-hours peak",
                    "points": 8,
                    "detail": f"Login occurred at {time_str} (deep overnight window).",
                }
            )

        if "password" in auth_method.lower() and "mfa" not in auth_method.lower():
            score += 7
            score_breakdown.append(
                {
                    "factor": "No MFA noted",
                    "points": 7,
                    "detail": f"Authentication method recorded as '{auth_method}'.",
                }
            )

        if get_city_coordinates(city) is None and city.lower() != "unknown":
            score += 5
            score_breakdown.append(
                {
                    "factor": "Unmapped location",
                    "points": 5,
                    "detail": f"City '{city}' is not in the known coordinate catalog.",
                }
            )

        score = min(100, score)
        severity = _score_to_severity(score)
        alert_id = _make_alert_id("UH", user, f"{dt.isoformat()}|{city}")

        alerts.append(
            {
                "user": user,
                "type": "Unusual Hours Login",
                "severity": severity,
                "time": dt.isoformat(),
                "reason": (
                    f"Successful login at {time_str} during unusual hours "
                    f"({start_hour:02d}:00 AM–{end_hour:02d}:00 AM) from {city}"
                ),
                "alert_id": alert_id,
                "rule_code": "UNUSUAL_HOURS",
                "risk_score": score,
                "window_start": dt.isoformat(),
                "window_end": dt.isoformat(),
                "what_happened": (
                    f"Account '{user}' completed a successful login at {time_str} on "
                    f"{dt.strftime('%Y-%m-%d')} from {city} using {auth_method}."
                ),
                "why_flagged": (
                    f"The timestamp falls within the monitored off-hours window "
                    f"({start_hour:02d}:00–{end_hour:02d}:00). Overnight logins may be legitimate "
                    f"(on-call work or remote time zones), but warrant review—especially alongside other alerts."
                ),
                "evidence": [_event_evidence(log, dt)],
                "score_breakdown": score_breakdown,
                "recommended_actions": [
                    "Check if the employee is on call, working overtime, or traveling in a different time zone.",
                    "Correlate this login with recent failed attempts or geographical anomalies for the same user.",
                    "Review session activity logs for unusual downloads or privilege changes.",
                    "Confirm the device matches the user's normal workstation.",
                ],
                "metadata": {
                    "login_hour": dt.hour,
                    "login_time_display": time_str,
                    "restricted_window": f"{start_hour:02d}:00–{end_hour:02d}:00",
                    "city": city,
                    "auth_method": auth_method,
                },
                "is_simulated": bool(log.get("is_simulated", True)),
            }
        )

    return alerts


def run_all_detections(
    logs: list[dict[str, Any]],
    brute_force_threshold: int = config.BRUTE_FORCE_THRESHOLD,
    brute_force_window_minutes: int = config.BRUTE_FORCE_WINDOW_MINUTES,
    geo_distance_threshold_km: float = config.GEO_DISTANCE_THRESHOLD_KM,
    geo_time_window_minutes: int = config.GEO_TIME_WINDOW_MINUTES,
    unusual_hour_start: int = config.UNUSUAL_HOUR_START,
    unusual_hour_end: int = config.UNUSUAL_HOUR_END,
) -> dict[str, Any]:
    """Run all three detection rules and return alerts plus execution diagnostics."""
    valid_events, skipped_invalid, duplicates_ignored = _deduplicate_parsed_events(logs)

    unknown_cities = sorted(
        {
            str(ev.get("city") or "Unknown").strip()
            for _, ev in valid_events
            if ev["status"] == "success" and get_city_coordinates(ev.get("city")) is None
        }
    )

    bf_alerts = detect_brute_force(
        logs,
        threshold=brute_force_threshold,
        window_minutes=brute_force_window_minutes,
    )
    geo_alerts = detect_geo_anomalies(
        logs,
        distance_threshold_km=geo_distance_threshold_km,
        window_minutes=geo_time_window_minutes,
    )
    uh_alerts = detect_unusual_hours(
        logs,
        start_hour=unusual_hour_start,
        end_hour=unusual_hour_end,
    )

    all_alerts = sorted(
        bf_alerts + geo_alerts + uh_alerts,
        key=lambda a: (a["risk_score"], a["time"]),
        reverse=True,
    )

    return {
        "alerts": all_alerts,
        "summary": {
            "total_input_events": len(logs),
            "valid_unique_events": len(valid_events),
            "skipped_invalid_events": skipped_invalid,
            "duplicate_events_ignored": duplicates_ignored,
            "unknown_cities_ignored_for_geo": unknown_cities,
            "brute_force_alerts": len(bf_alerts),
            "geo_anomaly_alerts": len(geo_alerts),
            "unusual_hours_alerts": len(uh_alerts),
            "total_alerts": len(all_alerts),
        },
        "config_used": {
            "brute_force_threshold": brute_force_threshold,
            "brute_force_window_minutes": brute_force_window_minutes,
            "geo_distance_threshold_km": geo_distance_threshold_km,
            "geo_time_window_minutes": geo_time_window_minutes,
            "unusual_hour_start": unusual_hour_start,
            "unusual_hour_end": unusual_hour_end,
        },
    }
