# Exposure — Stage 2

Pure Python 3.12 standard-library HTTP service extending Stage 1 with multi-ecosystem packages (`plain`, `wren`, `heron`, `crane`), shared-slot freeze-aware planning, yanked releases (`POST /yanks`), deployment freezes (`POST /freezes`), Stage 1 state import (`POST /_test/import`), and a self-contained operations dashboard (`GET /dashboard`). Zero third-party dependencies and zero runtime outbound network access.

## Build and Run (Docker)

Single command to build and start the service on port `8080` (override `PORT` as needed):

```bash
docker build -t exposure-stage-2 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-2
```

State is stored durably under `DATA_DIR` (defaults to `/app/data` in the container, or `./data` when run directly) using SQLite `journal_mode=WAL` and `synchronous=FULL`, preserving all committed state across container restarts including abrupt `SIGKILL`.

## Run Locally (Python 3.12 stdlib)

```bash
PORT=8080 python3 -u app.py
```

Open `http://127.0.0.1:8080/dashboard` in a browser for the self-contained operations dashboard.

### Environment Variables

- `PORT`: TCP listen port on `0.0.0.0` (default: `8080`).
- `DATA_DIR`: Directory for SQLite database files (default: `<script-dir>/data`, created automatically if absent).
