# Exposure — Stage 1

Pure Python 3.12 standard-library HTTP service (SQLite WAL+FULL persistence, zero third-party dependencies, zero runtime outbound network access).

## Build and Run (Docker)

Single command to build and start the service on port `8080` (override `PORT` as needed):

```bash
docker build -t exposure-stage-1 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
```

State is stored durably under `DATA_DIR` (defaults to `/app/data` in the container, or `./data` when run directly) using SQLite `journal_mode=WAL` and `synchronous=FULL`, preserving all committed state across container restarts including abrupt `SIGKILL`.

## Run Locally (Python 3.12 stdlib)

```bash
PORT=8080 python3 -u app.py
```

### Environment Variables

- `PORT`: TCP listen port on `0.0.0.0` (default: `8080`).
- `DATA_DIR`: Directory for SQLite database files (default: `<script-dir>/data`, created automatically if absent).
