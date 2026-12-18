# Exposure — Stage 3

Pure Python 3.12 standard-library HTTP service extending Stage 1 and Stage 2 with release dependency requirements (`requires` on `POST /releases`), top-level package reachability (`via` on exposures), dependency-aware cohort-bundle shared-slot planning obeying Stage 3 Rules 3 & 4, durable point-in-time historical reads (`as_of` on `GET /exposures`, `GET /summary`, and `GET /deployments/{deployment_id}`), and Stage 1 / Stage 2 / Stage 3 state import/export (`GET /_test/export`, `POST /_test/import`). Zero third-party dependencies and zero runtime outbound network access.

## Build and Run (Docker)

Single command to build and start the service on port `8080` (override `PORT` as needed):

```bash
docker build -t exposure-stage-3 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

State is stored durably under `DATA_DIR` (defaults to `/app/data` in the container, or `./data` when run directly) using SQLite `journal_mode=WAL` and `synchronous=FULL`, preserving all committed state (including release requirements and full historical `as_of` state) across container restarts including abrupt `SIGKILL`.

## Run Locally (Python 3.12 stdlib)

```bash
PORT=8080 python3 -u app.py
```

Open `http://127.0.0.1:8080/dashboard` in a browser for the self-contained operations dashboard.

### Environment Variables

- `PORT`: TCP listen port on `0.0.0.0` (default: `8080`).
- `DATA_DIR`: Directory for SQLite database files (default: `<script-dir>/data`, created automatically if absent).
