"""Self-contained Operations Dashboard HTML for Exposure Stage 4 (GET /dashboard)."""
from __future__ import annotations

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Exposure Operations Dashboard</title>
  <style>
    :root {
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #162032;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-hover: #0ea5e9;
      --danger-bg: #450a0a;
      --danger-border: #dc2626;
      --danger-text: #fecaca;
      --warn-bg: #451a03;
      --warn-border: #d97706;
      --warn-text: #fde68a;
      --open-bg: #172554;
      --open-border: #3b82f6;
      --open-text: #bfdbfe;
      --radius: 10px;
    }

    * { box-sizing: border-box; }
    [hidden] { display: none !important; }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }

    .shell {
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 20px 48px;
    }

    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }

    .brand h1 {
      margin: 0;
      font-size: 1.5rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }

    .brand p {
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 0.9rem;
    }

    .auth-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }

    .auth-bar label {
      font-size: 0.85rem;
      color: var(--muted);
      font-weight: 600;
    }

    input[type="text"], select {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 9px 12px;
      font-size: 0.92rem;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }

    input[type="text"] {
      width: 260px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    input[type="text"]:focus, select:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.2);
    }

    button {
      border: 1px solid transparent;
      border-radius: 8px;
      padding: 9px 16px;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, opacity 0.15s ease;
    }

    button:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--accent);
      color: #082f49;
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
    }

    .btn-secondary {
      background: var(--surface);
      color: var(--text);
      border-color: var(--border);
    }

    .btn-secondary:hover:not(:disabled) {
      background: #273549;
    }

    .error-banner {
      background: var(--danger-bg);
      border: 1px solid var(--danger-border);
      color: var(--danger-text);
      border-radius: var(--radius);
      padding: 14px 16px;
      margin-bottom: 20px;
      font-size: 0.95rem;
      font-weight: 500;
    }

    .welcome-hint {
      background: var(--surface);
      border: 1px dashed var(--border);
      border-radius: var(--radius);
      padding: 28px 24px;
      text-align: center;
      color: var(--muted);
    }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }

    .kpi-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 16px 18px;
    }

    .kpi-label {
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      font-weight: 600;
      margin-bottom: 6px;
    }

    .kpi-value {
      font-size: 1.75rem;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.02em;
    }

    .kpi-card.danger .kpi-value { color: #fca5a5; }
    .kpi-card.warn .kpi-value { color: #fcd34d; }

    .table-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow: hidden;
    }

    .table-toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
      background: var(--surface-alt);
    }

    .table-toolbar h2 {
      margin: 0;
      font-size: 1.05rem;
      font-weight: 600;
    }

    .toolbar-controls {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .toolbar-controls label {
      font-size: 0.85rem;
      color: var(--muted);
      font-weight: 600;
    }

    .table-wrap {
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }

    thead th {
      text-align: left;
      padding: 11px 16px;
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      border-bottom: 1px solid var(--border);
      background: var(--surface-alt);
      white-space: nowrap;
    }

    tbody td {
      padding: 11px 16px;
      border-bottom: 1px solid rgba(51, 65, 85, 0.55);
      vertical-align: middle;
    }

    tbody tr:last-child td {
      border-bottom: none;
    }

    tbody tr:hover {
      background: rgba(56, 189, 248, 0.05);
    }

    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.86rem;
    }

    .num {
      font-variant-numeric: tabular-nums;
    }

    .state-pill {
      display: inline-block;
      padding: 2px 10px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      border: 1px solid transparent;
      text-transform: lowercase;
    }

    .state-exploited {
      background: var(--danger-bg);
      border-color: var(--danger-border);
      color: var(--danger-text);
    }

    .state-overdue {
      background: var(--warn-bg);
      border-color: var(--warn-border);
      color: var(--warn-text);
    }

    .state-open {
      background: var(--open-bg);
      border-color: var(--open-border);
      color: var(--open-text);
    }

    .empty-state {
      padding: 28px 18px;
      text-align: center;
      color: var(--muted);
      font-size: 0.92rem;
    }

    .status-note {
      font-size: 0.82rem;
      color: var(--muted);
      margin-left: 8px;
    }
  </style>
</head>
<body>
  <main class="shell">
    <header>
      <div class="brand">
        <h1>Exposure Operations</h1>
        <p>Fleet risk overview and prioritized open exposures</p>
      </div>
      <div class="auth-bar">
        <label for="token-input">Ops token</label>
        <input id="token-input" type="text" data-testid="dashboard-token" autocomplete="off" spellcheck="false" placeholder="Enter ops bearer token">
        <button type="button" class="btn-primary" data-testid="dashboard-open">Open</button>
        <button type="button" class="btn-secondary" data-testid="dashboard-refresh">Refresh</button>
      </div>
    </header>

    <div data-testid="dashboard-error" class="error-banner" role="alert" hidden></div>

    <div id="welcome-hint" class="welcome-hint">
      Enter an operations token and select <strong>Open</strong> to view fleet status and open exposures.
    </div>

    <section id="fleet-panel" hidden>
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Day</div>
          <div class="kpi-value" data-testid="summary-day"></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Open Exposures</div>
          <div class="kpi-value" data-testid="summary-open-exposures"></div>
        </div>
        <div class="kpi-card warn">
          <div class="kpi-label">Overdue</div>
          <div class="kpi-value" data-testid="summary-overdue"></div>
        </div>
        <div class="kpi-card danger">
          <div class="kpi-label">Exploited Open</div>
          <div class="kpi-value" data-testid="summary-exploited-open"></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Fleet Risk</div>
          <div class="kpi-value" data-testid="summary-risk"></div>
        </div>
      </div>

      <div class="table-card">
        <div class="table-toolbar">
          <div>
            <h2 style="display:inline;">Open Exposures</h2>
            <span id="table-note" class="status-note"></span>
          </div>
          <div class="toolbar-controls">
            <label for="ecosystem-select">Ecosystem</label>
            <select id="ecosystem-select" data-testid="exposures-ecosystem">
              <option value="">All ecosystems</option>
              <option value="plain">plain</option>
              <option value="wren">wren</option>
              <option value="heron">heron</option>
              <option value="crane">crane</option>
            </select>
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Deployment</th>
                <th>Advisory</th>
                <th>Package</th>
                <th>Version</th>
                <th>Fix By</th>
                <th>State</th>
              </tr>
            </thead>
            <tbody data-testid="exposures"></tbody>
          </table>
        </div>
        <div id="exposures-empty" class="empty-state" hidden>No open exposures match this filter.</div>
      </div>
    </section>
  </main>

  <script>
    (function () {
      "use strict";

      var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
      var openBtn = document.querySelector('[data-testid="dashboard-open"]');
      var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
      var errorEl = document.querySelector('[data-testid="dashboard-error"]');
      var welcomeEl = document.getElementById("welcome-hint");
      var fleetPanel = document.getElementById("fleet-panel");
      var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
      var exposuresBody = document.querySelector('[data-testid="exposures"]');
      var emptyEl = document.getElementById("exposures-empty");
      var tableNote = document.getElementById("table-note");

      var summaryEls = {
        day: document.querySelector('[data-testid="summary-day"]'),
        open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
        overdue: document.querySelector('[data-testid="summary-overdue"]'),
        exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
        risk: document.querySelector('[data-testid="summary-risk"]')
      };

      var activeToken = "";
      var requestSeq = 0;

      function clearFleet() {
        fleetPanel.hidden = true;
        exposuresBody.textContent = "";
        emptyEl.hidden = true;
        tableNote.textContent = "";
        Object.keys(summaryEls).forEach(function (k) {
          summaryEls[k].textContent = "";
        });
      }

      function showError(message) {
        clearFleet();
        welcomeEl.hidden = true;
        errorEl.textContent = message;
        errorEl.hidden = false;
      }

      function clearError() {
        errorEl.textContent = "";
        errorEl.hidden = true;
      }

      function setBusy(busy) {
        openBtn.disabled = busy;
        refreshBtn.disabled = busy;
        ecoSelect.disabled = busy;
      }

      function renderSummary(summary) {
        summaryEls.day.textContent = String(summary.day);
        summaryEls.open_exposures.textContent = String(summary.open_exposures);
        summaryEls.overdue.textContent = String(summary.overdue);
        summaryEls.exploited_open.textContent = String(summary.exploited_open);
        summaryEls.risk.textContent = String(summary.risk);
      }

      function renderExposures(list, hasMore) {
        exposuresBody.textContent = "";
        if (!list.length) {
          emptyEl.hidden = false;
          tableNote.textContent = "Showing 0";
          return;
        }
        emptyEl.hidden = true;
        tableNote.textContent = hasMore ? ("Showing first " + list.length) : ("Showing " + list.length);

        var frag = document.createDocumentFragment();
        for (var i = 0; i < list.length; i++) {
          var exp = list[i];
          var key = exp.deployment_id + "/" + exp.advisory_id;
          var state = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");

          var tr = document.createElement("tr");
          tr.setAttribute("data-testid", "exposure-" + key);

          var tdDep = document.createElement("td");
          tdDep.className = "mono";
          tdDep.textContent = exp.deployment_id;
          tr.appendChild(tdDep);

          var tdAdv = document.createElement("td");
          tdAdv.className = "mono";
          tdAdv.textContent = exp.advisory_id;
          tr.appendChild(tdAdv);

          var tdPkg = document.createElement("td");
          tdPkg.className = "mono";
          tdPkg.setAttribute("data-testid", "exposure-" + key + "-package");
          tdPkg.textContent = exp.ecosystem + " " + exp.package;
          tr.appendChild(tdPkg);

          var tdVer = document.createElement("td");
          tdVer.className = "mono";
          tdVer.setAttribute("data-testid", "exposure-" + key + "-version");
          tdVer.textContent = exp.version;
          tr.appendChild(tdVer);

          var tdDue = document.createElement("td");
          tdDue.className = "num";
          tdDue.setAttribute("data-testid", "exposure-" + key + "-due");
          tdDue.textContent = String(exp.fix_by);
          tr.appendChild(tdDue);

          var tdState = document.createElement("td");
          var pill = document.createElement("span");
          pill.className = "state-pill state-" + state;
          pill.setAttribute("data-testid", "exposure-" + key + "-state");
          pill.textContent = state;
          tdState.appendChild(pill);
          tr.appendChild(tdState);

          frag.appendChild(tr);
        }
        exposuresBody.appendChild(frag);
      }

      async function fetchJson(url, token) {
        var resp = await fetch(url, {
          method: "GET",
          headers: { "Authorization": "Bearer " + token },
          cache: "no-store"
        });
        var payload = null;
        try {
          payload = await resp.json();
        } catch (_err) {
          payload = null;
        }
        return { ok: resp.ok, status: resp.status, payload: payload };
      }

      function formatApiError(res) {
        if (res.payload && res.payload.error && res.payload.error.message) {
          return res.payload.error.message + " (" + res.status + ")";
        }
        if (res.status === 401) {
          return "Authentication failed: unknown or invalid token.";
        }
        if (res.status === 403) {
          return "Access denied: an operations token is required.";
        }
        return "Request failed with status " + res.status + ".";
      }

      async function loadFleet(token) {
        var seq = ++requestSeq;
        if (!token) {
          showError("Enter an operations token to view the fleet.");
          return;
        }

        setBusy(true);
        try {
          var eco = ecoSelect.value;
          var expUrl = "/exposures?limit=50" + (eco ? ("&ecosystem=" + encodeURIComponent(eco)) : "");
          var results = await Promise.all([
            fetchJson("/summary", token),
            fetchJson(expUrl, token)
          ]);
          if (seq !== requestSeq) {
            return;
          }
          var sumRes = results[0];
          var expRes = results[1];
          if (!sumRes.ok) {
            showError(formatApiError(sumRes));
            return;
          }
          if (!expRes.ok) {
            showError(formatApiError(expRes));
            return;
          }
          activeToken = token;
          clearError();
          welcomeEl.hidden = true;
          renderSummary(sumRes.payload);
          renderExposures(expRes.payload.exposures || [], Boolean(expRes.payload.has_more));
          fleetPanel.hidden = false;
        } catch (_err) {
          if (seq !== requestSeq) {
            return;
          }
          showError("Unable to reach the Exposure service.");
        } finally {
          if (seq === requestSeq) {
            setBusy(false);
          }
        }
      }

      openBtn.addEventListener("click", function () {
        activeToken = tokenInput.value.trim();
        loadFleet(activeToken);
      });

      tokenInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") {
          ev.preventDefault();
          activeToken = tokenInput.value.trim();
          loadFleet(activeToken);
        }
      });

      refreshBtn.addEventListener("click", function () {
        var tok = activeToken || tokenInput.value.trim();
        loadFleet(tok);
      });

      ecoSelect.addEventListener("change", function () {
        var tok = activeToken || tokenInput.value.trim();
        if (tok) {
          loadFleet(tok);
        }
      });
    })();
  </script>
</body>
</html>
"""
