"""Centralized configuration for NIGHTWATCH AI backend."""

from pathlib import Path
import os

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(BASE_DIR / ".env")

DATA_DIR = Path(os.getenv("NIGHTWATCH_DATA_DIR", str(BASE_DIR / "data")))
SAMPLE_CSV_PATH = Path(
    os.getenv("NIGHTWATCH_SAMPLE_CSV", str(DATA_DIR / "sample_logins.csv"))
)

# SQLite by default; keep database URL configurable for future PostgreSQL migration.
DATABASE_PATH = Path(
    os.getenv("NIGHTWATCH_DB_PATH", str(DATA_DIR / "nightwatch.db"))
)
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATABASE_PATH}")

# Detection thresholds (configurable via environment variables)
BRUTE_FORCE_THRESHOLD = int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))
BRUTE_FORCE_WINDOW_MINUTES = int(os.getenv("BRUTE_FORCE_WINDOW_MINUTES", "10"))

GEO_DISTANCE_THRESHOLD_KM = float(os.getenv("GEO_DISTANCE_THRESHOLD_KM", "3000.0"))
GEO_TIME_WINDOW_MINUTES = int(os.getenv("GEO_TIME_WINDOW_MINUTES", "60"))

# Unusual hours interval: 01:00:00 inclusive through 04:00:00 inclusive.
UNUSUAL_HOUR_START = int(os.getenv("UNUSUAL_HOUR_START", "1"))
UNUSUAL_HOUR_END = int(os.getenv("UNUSUAL_HOUR_END", "4"))

# Incident correlation window
CORRELATION_WINDOW_HOURS = int(os.getenv("CORRELATION_WINDOW_HOURS", "24"))

# Security limits for file uploads
MAX_UPLOAD_SIZE_BYTES = int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(5 * 1024 * 1024)))  # 5 MB
MAX_CSV_ROWS = int(os.getenv("MAX_CSV_ROWS", "25000"))

# CORS origins for React + Vite frontend (production Render + local dev)
_raw_origins = os.getenv(
    "CORS_ORIGINS",
    "https://nightwatch-ai-1.onrender.com,http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173",
)
CORS_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in _raw_origins.split(",")
    if origin.strip()
]
