# Deployment Guide — THE FORGOTTEN BUCKET

## 1. Environment Variables
Copy `.env.example` to `.env` and configure:
- `FLAG_PREFIX`: Default `BREACH`
- `FLAG_MODE`: `per_instance` (default) or `per_session`
- `CHALLENGE_FLAG`: Optional static override (leave empty for HMAC-derived dynamic flags)
- `HMAC_SECRET` / `INSTANCE_SECRET`: 64-char hex secrets (auto-generated in `render.yaml`, recommended for multi-restart persistence)
- `HOST_PORT`: Default `8086`

## 2. Organizer Stack (`docker-compose.yml`)
```bash
docker compose up --build -d
```
Hardening applied:
- Non-root UID `10001` (`backend`) and unprivileged Nginx (`nginx`)
- `read_only: true` root filesystems with size-capped `tmpfs` on `/tmp`
- `cap_drop: [ALL]` and `no-new-privileges:true`
- Immutable read-only `evidence.db` (`0444`, `?mode=ro&immutable=1`) + single-worker WAL `state.db`
- `/docs`, `/redoc`, `/openapi.json` disabled (`404`); frontend `sourcemap: false`

## 3. Single-Container Cloud Deployment (`Dockerfile` / `render.yaml`)
```bash
docker build -t pelagic-forgotten-bucket .
docker run -d --name pelagic-forgotten-bucket -p 8080:8080 -e PORT=8080 pelagic-forgotten-bucket
```
For Render, connect the repository using `render.yaml` (`runtime: docker`, `healthCheckPath: /api/health`).
