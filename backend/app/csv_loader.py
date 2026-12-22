"""CSV parsing and strict validation utilities for login records."""

import csv
from datetime import datetime, timezone
import io
from pathlib import Path
from typing import Any

from . import config

VALID_STATUSES = {"success", "failed", "failure", "fail", "ok", "succeeded"}

# Flexible column aliases to accommodate common log exports
COLUMN_ALIASES: dict[str, list[str]] = {
    "user": ["user", "username", "employee", "account", "email"],
    "timestamp": ["timestamp", "time", "datetime", "login_time", "event_time"],
    "status": ["status", "result", "outcome", "login_status"],
    "ip_address": ["ip_address", "ip", "source_ip", "client_ip"],
    "city": ["city", "location", "login_city"],
    "country": ["country", "region"],
    "device": ["device", "user_agent", "endpoint", "client"],
    "department": ["department", "dept", "team"],
    "auth_method": ["auth_method", "method", "mfa", "factor"],
}


def normalize_timestamp(raw_ts: str) -> str:
    """Validate and normalize an ISO-8601 (or common space-separated) timestamp string."""
    if not raw_ts or not isinstance(raw_ts, str):
        raise ValueError("Missing timestamp")
    cleaned = raw_ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.replace(microsecond=0).isoformat()


def normalize_status(raw_status: str) -> str:
    """Normalize login status to 'success' or 'failed'."""
    if not raw_status or not isinstance(raw_status, str):
        raise ValueError("Missing status")
    val = raw_status.strip().lower()
    if val in {"success", "ok", "succeeded"}:
        return "success"
    if val in {"failed", "failure", "fail"}:
        return "failed"
    raise ValueError(f"Invalid status '{raw_status}'; expected 'success' or 'failed'")


def _resolve_header_map(fieldnames: list[str]) -> dict[str, str]:
    normalized = {name.strip().lower(): name for name in fieldnames if name}
    mapping: dict[str, str] = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in normalized:
                mapping[canonical] = normalized[alias]
                break
    return mapping


def parse_login_csv_bytes(
    raw_bytes: bytes,
    source: str = "csv_upload",
    max_size_bytes: int = config.MAX_UPLOAD_SIZE_BYTES,
    max_rows: int = config.MAX_CSV_ROWS,
) -> dict[str, Any]:
    """Validate and parse uploaded CSV bytes into normalized login events.

    Returns dict with keys: events, warnings, errors, total_rows, valid_rows, rejected_rows.
    Raises ValueError on fatal file-level issues (empty file, oversized, missing required headers).
    """
    if not raw_bytes:
        raise ValueError("Uploaded CSV file is empty.")
    if len(raw_bytes) > max_size_bytes:
        mb = max_size_bytes / (1024 * 1024)
        raise ValueError(f"CSV file exceeds the maximum allowed size of {mb:.1f} MB.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("CSV file must be UTF-8 encoded text.")

    stripped = text.strip()
    if not stripped:
        raise ValueError("Uploaded CSV file contains no data.")

    reader = csv.DictReader(io.StringIO(stripped))
    if not reader.fieldnames:
        raise ValueError("CSV file is missing a header row.")

    header_map = _resolve_header_map(list(reader.fieldnames))
    required = ["user", "timestamp", "status"]
    missing = [col for col in required if col not in header_map]
    if missing:
        raise ValueError(
            f"CSV is missing required column(s): {', '.join(missing)}. "
            f"Found columns: {', '.join(reader.fieldnames)}"
        )

    events: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    warnings: list[str] = []
    total_rows = 0

    for row_num, row in enumerate(reader, start=2):
        total_rows += 1
        if total_rows > max_rows:
            warnings.append(f"Row limit ({max_rows}) reached; remaining rows were skipped.")
            break

        try:
            user = (row.get(header_map["user"]) or "").strip()
            if not user:
                raise ValueError("Missing user")

            timestamp = normalize_timestamp(row.get(header_map["timestamp"]) or "")
            status = normalize_status(row.get(header_map["status"]) or "")

            def _opt(key: str, default: str) -> str:
                if key not in header_map:
                    return default
                val = (row.get(header_map[key]) or "").strip()
                return val if val else default

            events.append(
                {
                    "user": user,
                    "timestamp": timestamp,
                    "status": status,
                    "ip_address": _opt("ip_address", "0.0.0.0"),
                    "city": _opt("city", "Unknown"),
                    "country": _opt("country", "Unknown"),
                    "device": _opt("device", "Unknown"),
                    "department": _opt("department", "General"),
                    "auth_method": _opt("auth_method", "Password"),
                    "source": source,
                    "is_simulated": True,
                }
            )
        except Exception as exc:
            errors.append({"row": row_num, "error": str(exc)})

    if total_rows == 0:
        raise ValueError("CSV file contains headers only and no login records.")

    return {
        "events": events,
        "errors": errors,
        "warnings": warnings,
        "total_rows": total_rows,
        "valid_rows": len(events),
        "rejected_rows": len(errors),
    }


def load_csv_file(path: Path, source: str = "sample_dataset") -> dict[str, Any]:
    """Read and parse a local CSV dataset file."""
    return parse_login_csv_bytes(Path(path).read_bytes(), source=source)
