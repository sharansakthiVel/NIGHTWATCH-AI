# NIGHTWATCH AI — Deployment Guide

## Environment Configuration

### Backend (`backend/.env`)

Copy `backend/.env.example` to `backend/.env`:

- `DATABASE_URL` — Defaults to local SQLite (`sqlite:///data/nightwatch.db`). Replace with a PostgreSQL connection string when swapping the repository adapter for production.
- `CORS_ORIGINS` — Comma-separated allowed frontend origins (e.g., `https://nightwatch-ai-1.onrender.com`).
- `BRUTE_FORCE_THRESHOLD`, `BRUTE_FORCE_WINDOW_MINUTES`
- `GEO_DISTANCE_THRESHOLD_KM`, `GEO_TIME_WINDOW_MINUTES`
- `UNUSUAL_HOUR_START`, `UNUSUAL_HOUR_END`
- `CORRELATION_WINDOW_HOURS`
- `MAX_UPLOAD_SIZE_BYTES` — Defaults to 5 MB to prevent oversized upload abuse.

### Frontend (`frontend/.env`)

Copy `frontend/.env.example` to `frontend/.env`:

- `VITE_API_BASE_URL` — Public backend base URL (`https://nightwatch-ai-d4sg.onrender.com` in production; leave empty during local Vite dev to use the proxy).

## Production Build Commands

### Backend

```bash
pip install -r backend/requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend
npm ci
npm run build
# Serve frontend/dist via Nginx, Vercel, Netlify, or Cloudflare Pages
```

## Security Checklist

- Synthetic data only; never upload sensitive employee passwords or tokens.
- Keep `.env` files out of version control.
- Restrict `CORS_ORIGINS` to trusted domains in production.
- Enforce reverse-proxy TLS (HTTPS) and request rate limits.
- Upload handler accepts UTF-8 `.csv` only with strict row and size limits and executes no uploaded content.
