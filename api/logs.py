"""
Flow logs page — a separate, static browsing view of historical predictions,
deliberately kept apart from the live dashboard. The live dashboard shows
"what's happening right now"; this page shows "what happened, and when,"
with filtering and pagination. Same flat, no-gradient visual style as the
live dashboard, just a table instead of a chart.
"""

LOGS_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NIDS Flow Logs</title>
<style>
  :root {
    --bg: #ffffff;
    --panel: #f6f8fa;
    --border: #d0d7de;
    --text: #1f2328;
    --muted: #59636e;
    --danger: #cf222e;
    --danger-bg: #ffebe9;
    --accent: #0969da;
  }
  * { box-sizing: border-box; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    margin: 0;
    padding: 24px;
  }
  h1 { font-size: 18px; font-weight: 600; margin: 0 0 4px 0; }
  .subtitle { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
  a.back-link { color: var(--accent); text-decoration: none; font-size: 13px; }
  a.back-link:hover { text-decoration: underline; }

  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px;
    margin-bottom: 16px;
  }

  .controls { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  select, input[type=number] {
    background: #fff; border: 1px solid var(--border); color: var(--text);
    padding: 6px 10px; border-radius: 4px; font-family: inherit; font-size: 13px;
  }
  button {
    background: #fff; border: 1px solid var(--border); color: var(--text);
    padding: 6px 14px; border-radius: 4px; cursor: pointer; font-family: inherit; font-size: 13px;
  }
  button:hover { background: var(--panel); }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.03em; }
  tr:hover { background: var(--panel); }

  .label-tag {
    display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600;
    background: #f6f8fa; border: 1px solid var(--border); color: var(--text);
  }
  .label-tag.attack { background: var(--danger-bg); border-color: var(--danger); color: var(--danger); }

  .drift-badge {
    display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600;
    background: #fff8e1; border: 1px solid #d4a72c; color: #7d5a00;
  }
  .no-drift { color: var(--muted); font-size: 12px; }

  .pagination { display: flex; justify-content: space-between; align-items: center; margin-top: 12px; font-size: 13px; color: var(--muted); }
</style>
</head>
<body>

<a class="back-link" href="/dashboard">&larr; Back to live dashboard</a>
<h1 style="margin-top:10px;">Flow Logs</h1>
<div class="subtitle">Historical view of captured and scored flows — not live, does not auto-refresh</div>

<div class="panel">
  <div class="controls">
    <label style="font-size:13px;color:var(--muted);">Label:
      <select id="labelFilter">
        <option value="">All</option>
        <option value="BENIGN">BENIGN</option>
        <option value="DDoS">DDoS</option>
        <option value="Brute Force">Brute Force</option>
        <option value="Infiltration">Infiltration</option>
        <option value="PortScan">PortScan</option>
      </select>
    </label>
    <label style="font-size:13px;color:var(--muted);">Rows per page:
      <input type="number" id="pageSize" value="50" min="10" max="500" style="width:70px;">
    </label>
    <button class="primary" onclick="loadPage(0)">Apply / Refresh</button>
  </div>
</div>

<div class="panel">
  <table>
    <thead>
      <tr><th>Timestamp</th><th>Source IP</th><th>Destination IP</th><th>Label</th><th>Confidence</th><th>Drift Context</th></tr>
    </thead>
    <tbody id="logsBody">
      <tr><td colspan="6" style="color:var(--muted);">Loading...</td></tr>
    </tbody>
  </table>
  <div class="pagination">
    <button onclick="prevPage()">&larr; Previous</button>
    <span id="pageInfo">Page 1</span>
    <button onclick="nextPage()">Next &rarr;</button>
  </div>
</div>

<script>
let currentOffset = 0;
let driftWindows = []; // [{window_start: Date, window_end: Date, drifted_features: [...]}]

async function loadDriftWindows() {
  try {
    const res = await fetch('/drift/windows');
    const data = await res.json();
    // Server timestamps are UTC (enforced via TZ=UTC in docker-compose.yml) — do not
    // assume local time here even though a prior fix did, because the underlying
    // database backend changed.
    driftWindows = data.windows.map(w => ({
      start: w.window_start ? new Date(w.window_start.replace(' ', 'T') + 'Z') : null,
      end: w.window_end ? new Date(w.window_end.replace(' ', 'T') + 'Z') : null,
      features: w.drifted_features
    }));
  } catch (e) { console.error('Failed to load drift windows', e); }
}

function driftContextFor(timestampStr) {
  // Server timestamps are UTC (enforced via TZ=UTC in docker-compose.yml) — do not
  // assume local time here even though a prior fix did, because the underlying
  // database backend changed.
  const t = new Date(timestampStr.replace(' ', 'T') + 'Z');
  for (const w of driftWindows) {
    if (w.start && w.end && t >= w.start && t <= w.end) {
      return w.features;
    }
  }
  return null;
}

async function loadPage(offset) {
  currentOffset = Math.max(0, offset);
  const label = document.getElementById('labelFilter').value;
  const pageSize = parseInt(document.getElementById('pageSize').value, 10) || 50;

  await loadDriftWindows();

  let url = `/predictions/recent?limit=${pageSize}&offset=${currentOffset}`;
  if (label) url += `&label=${encodeURIComponent(label)}`;

  const res = await fetch(url);
  const data = await res.json();

  const body = document.getElementById('logsBody');
  body.innerHTML = '';
  if (data.predictions.length === 0) {
    body.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">No rows found for this page/filter.</td></tr>';
  }
  for (const p of data.predictions) {
    const tr = document.createElement('tr');
    const tagClass = p.label === 'BENIGN' ? 'label-tag' : 'label-tag attack';
    const drifted = driftContextFor(p.timestamp);
    const driftCell = drifted
      ? `<span class="drift-badge" title="${drifted.join(', ')}">Part of drifted batch (${drifted.length} feature${drifted.length > 1 ? 's' : ''})</span>`
      : `<span class="no-drift">—</span>`;
    // p.timestamp is UTC text from the server (e.g. "2026-08-26 09:41:00");
    // parse it the same way as elsewhere, then format for display in the
    // viewer's own local timezone rather than showing the raw UTC string.
    const displayTs = new Date(p.timestamp.replace(' ', 'T') + 'Z').toLocaleString();
    tr.innerHTML = `
      <td>${displayTs}</td>
      <td>${p.src_ip}</td>
      <td>${p.dst_ip}</td>
      <td><span class="${tagClass}">${p.label}</span></td>
      <td>${p.confidence}</td>
      <td>${driftCell}</td>
    `;
    body.appendChild(tr);
  }

  document.getElementById('pageInfo').textContent =
    `Rows ${currentOffset + 1}–${currentOffset + data.predictions.length}`;
}

function nextPage() {
  const pageSize = parseInt(document.getElementById('pageSize').value, 10) || 50;
  loadPage(currentOffset + pageSize);
}

function prevPage() {
  const pageSize = parseInt(document.getElementById('pageSize').value, 10) || 50;
  loadPage(currentOffset - pageSize);
}

loadPage(0);
</script>

</body>
</html>
"""
