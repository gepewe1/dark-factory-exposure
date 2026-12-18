# Exposure — Stage 4

Pure Python 3.12 standard-library HTTP service implementing the complete Exposure Stages 1–4 specification: multi-ecosystem version grammars (`plain`, `wren`, `heron`, `crane`), release requirements (`requires`) and top-level reachability (`via`), advisory amendments (`POST /advisories/{id}/amendments`), withdrawals (`POST /advisories/{id}/withdrawal`), late exploit flags (`since`), moment-based exposure timelines with late scans (up to 14 days behind), dynamic Rule 5 `fix_by`, point-in-time historical reads (`as_of`) and knowledge-cutoff reads (`known`), accepted risk (`POST /acceptances`), an accepted-risk-aware and interrupted-team-adaptive cohort-bundle shared-slot planner, Stage 1/2/3/4 state import/export (`GET /_test/export`, `POST /_test/import`), and a self-contained operations dashboard (`GET /dashboard`). Zero third-party dependencies and zero runtime outbound network access.

## Build and Run (Docker)

Single command to build and start the service on port `8080` (override `PORT` as needed):

```bash
docker build -t exposure-stage-4 . && docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

State is stored durably under `DATA_DIR` (defaults to `/app/data` in the container, or `./data` when run directly) using SQLite `journal_mode=WAL` and `synchronous=FULL`, preserving all committed state (including advisory revisions, withdrawals, late scans, acceptances, and full `as_of`/`known` history) across container restarts including abrupt `SIGKILL`.

## Run Locally (Python 3.12 stdlib)

```bash
PORT=8080 python3 -u app.py
```

Open `http://127.0.0.1:8080/dashboard` in a browser for the self-contained operations dashboard.

### Environment Variables

- `PORT`: TCP listen port on `0.0.0.0` (default: `8080`).
- `DATA_DIR`: Directory for SQLite database files (default: `<script-dir>/data`, created automatically if absent).
