"""
Live dashboard, served at GET /dashboard. Plain HTML/CSS/JS, no build step,
no external libraries or CDN dependencies.

Visual design notes: flat, light, professional palette (white background,
GitHub-style muted status colors) — no gradients, no glow/box-shadow effects,
no neon dark-terminal aesthetic. Chosen deliberately after feedback that an
earlier neon-green-on-black version read as a generic "AI-generated hacker
dashboard" look rather than something that could pass for a real product.

This page shows LIVE status only — a rolling window of "what's happening
right now." Historical browsing lives on a separate page (GET /logs,
logs.py) rather than being crammed into this same view, since "current
status" and "historical record" are different jobs with different UX needs.
"""

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>NIDS Live Dashboard</title>
<style>
  :root {
    --bg: #ffffff;
    --panel: #f6f8fa;
    --border: #d0d7de;
    --text: #1f2328;
    --muted: #59636e;
    --ok: #1a7f37;
    --ok-bg: #dafbe1;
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
  a.logs-link { color: var(--accent); text-decoration: none; font-size: 13px; }
  a.logs-link:hover { text-decoration: underline; }

  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px;
    margin-bottom: 20px;
  }
  .panel h2 {
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
    margin: 0 0 12px 0;
    font-weight: 600;
  }

  .banner {
    padding: 12px 18px; border-radius: 6px; font-size: 14px; font-weight: 600;
    margin-bottom: 20px; display: flex; align-items: center; gap: 10px;
    border: 1px solid var(--border);
  }
  .banner.normal { background: var(--ok-bg); border-color: var(--ok); color: var(--ok); }
  .banner.alert { background: var(--danger-bg); border-color: var(--danger); color: var(--danger); }
  .banner .reason { font-weight: 400; color: var(--muted); font-size: 12px; margin-left: auto; }

  .freshness { font-size: 12px; color: var(--muted); margin: -14px 0 20px 2px; }

  .controls { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  input[type=text] {
    background: #fff; border: 1px solid var(--border); color: var(--text);
    padding: 6px 10px; border-radius: 4px; font-family: inherit; font-size: 13px;
  }
  button {
    background: #fff; border: 1px solid var(--border); color: var(--text);
    padding: 6px 14px; border-radius: 4px; cursor: pointer; font-family: inherit; font-size: 13px;
  }
  button:hover { background: var(--panel); }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  button.danger { background: var(--danger); border-color: var(--danger); color: #fff; font-weight: 600; }

  .status-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 6px; }
  .status-dot.on { background: var(--ok); }
  .status-dot.off { background: var(--muted); }

  .stats { display: flex; gap: 24px; margin-top: 12px; font-size: 13px; color: var(--muted); }
  .stats b { color: var(--text); }

  canvas { display: block; background: #fff; border: 1px solid var(--border); border-radius: 4px; }
  .chart-info { display: flex; justify-content: space-between; font-size: 12px; color: var(--muted); margin-top: 8px; }

  .drift-strip { display: flex; flex-wrap: wrap; gap: 4px; }
  .drift-chip {
    font-size: 11px; padding: 3px 8px; border-radius: 4px;
    background: #fff; border: 1px solid var(--border); color: var(--muted);
  }
  .drift-chip.drifted { background: var(--danger-bg); border-color: var(--danger); color: var(--danger); font-weight: 600; }

  .legend { display: flex; gap: 16px; font-size: 12px; color: var(--muted); margin-top: 10px; }
  .legend span { display: inline-flex; align-items: center; gap: 6px; }
  .line-swatch { width: 14px; height: 2px; display: inline-block; }
</style>
</head>
<body>

<a class="logs-link" href="/logs" target="_blank" rel="noopener">View flow logs (opens in new tab) &rarr;</a>
<h1 style="margin-top:10px;">NIDS Live Dashboard</h1>
<div class="subtitle">Real-time view of your own captured network traffic and drift status</div>

<div class="panel" style="background:#fff;">
  <h2>How to read this dashboard</h2>
  <p style="font-size:13px;line-height:1.6;margin:0 0 10px 0;">
    <b>Live Traffic chart:</b> think of this like a security guard checking IDs against a
    "known troublemakers" photo book (the classifier). If traffic matches a pattern he's
    seen before (DDoS, Brute Force, PortScan, Infiltration), he stops it — the line turns
    red. But if someone new walks in who isn't in his photo book, he waves them through
    without a second thought, even if something about them is genuinely unusual. That's
    exactly what happens with traffic types the model wasn't trained to recognize.
  </p>
  <p style="font-size:13px;line-height:1.6;margin:0;">
    <b>Feature Drift check:</b> think of this like a smoke detector instead of the guard.
    It has no idea what's actually on fire, and it doesn't check anyone's ID — it just
    notices when the air (the statistical shape of recent traffic) smells different than
    usual and sounds an alarm. It can catch things the guard walks right past, precisely
    because it isn't trying to recognize a specific threat, only a change from normal.
  </p>
</div>

<div class="banner normal" id="overallBanner">
  <span id="bannerText">SYSTEM STATUS: NORMAL</span>
  <span class="reason" id="bannerReason">No attack labels or drift detected yet</span>
</div>
<div class="freshness" id="driftFreshness">Drift status: no check run yet</div>

<div class="panel">
  <h2>Capture Control</h2>
  <div class="controls">
    <span><span class="status-dot off" id="statusDot"></span><span id="statusText">Unknown</span></span>
    <input type="text" id="interfaceInput" placeholder="e.g. Wi-Fi" value="Wi-Fi">
    <button class="primary" onclick="startCapture()">Start Capture</button>
    <button class="danger" onclick="stopCapture()">Stop Capture</button>
    <button onclick="runDriftCheck()">Run Drift Check Now</button>
    <label style="font-size:13px;color:var(--muted);margin-left:8px;">
      <input type="checkbox" id="autoDrift" checked> Auto drift-check every 30s
    </label>
  </div>
  <div class="stats">
    <div>Total flows (this session): <b id="totalFlows">–</b></div>
    <div>Attack-labeled (this session): <b id="attackCount">–</b></div>
    <div>Last drift check: <b id="driftSummary">–</b></div>
  </div>
</div>

<div class="panel">
  <h2>Live Traffic — flows per interval</h2>
  <canvas id="trafficChart" width="1160" height="220"></canvas>
  <div class="chart-info">
    <span>Last <span id="windowSeconds">120</span>s, updates every 3s</span>
    <span>Current rate: <b id="currentRate">–</b> flows / 3s</span>
  </div>
  <div class="legend">
    <span><span class="line-swatch" style="background:var(--muted)"></span> Normal traffic</span>
    <span><span class="line-swatch" style="background:var(--danger)"></span> Attack-labeled present in interval</span>
  </div>
</div>

<div class="panel">
  <h2>Feature Drift — since last check</h2>
  <button onclick="toggleDriftDetail()" id="driftToggleBtn">Show feature detail</button>
  <div class="drift-strip" id="driftStrip" style="display:none; margin-top:12px;">
    <span class="drift-chip">No drift check run yet — click "Run Drift Check Now" above</span>
  </div>
</div>

<script>
const HISTORY_LENGTH = 40; // number of samples shown (40 samples * 3s = ~120s window)
// Classifier "recent" already means the last 20 chart samples (~60s), not
// forever — see recentClassifierAttack below. The drift signal never had an
// equivalent expiry, which is the actual root cause of alerts that stuck
// forever: a check's result was displayed as current for as long as it
// remained the latest row in the database, with no time limit at all. Giving
// it the same ~60s window the classifier side already uses means a quiet
// network (no fresh check confirming continued drift) naturally falls back
// to NORMAL on its own, exactly like the classifier side already does.
const DRIFT_STALE_MS = 60000;

// This tab's own session start — captured once, at script load, and never
// reassigned. The live dashboard must never reach back further than this:
// any prediction/drift data that already existed before this line ran
// belongs to a previous session (or no session at all) and must not be
// treated as this session's current status. Only cleared by an actual
// reload of this tab (F5/Ctrl+F5), since that's the only thing that re-runs
// this script from scratch.
const sessionStartAt = new Date();

let history = [];          // [{count: newFlowsThisInterval, attack: bool}, ...]
let lastTotal = null;      // all-time total from /predictions/summary, used only to compute deltas
let lastAttackCount = null;
let sessionFlowCount = 0;      // flows seen since sessionStartAt — what's actually displayed
let sessionAttackCount = 0;
let latestDriftHasIssue = false;
let latestDriftFeatureNames = [];
let recentClassifierAttack = false;
let latestDriftCheckAt = null; // Date of the most recent drift check *this session* has seen

function updateDriftFreshness() {
  const el = document.getElementById('driftFreshness');
  if (!latestDriftCheckAt) {
    el.textContent = 'Drift status: no check completed yet this session';
    return;
  }
  const secondsAgo = Math.max(0, Math.round((Date.now() - latestDriftCheckAt.getTime()) / 1000));
  const ageText = secondsAgo < 60 ? secondsAgo + 's ago' : Math.round(secondsAgo / 60) + 'm ago';
  el.textContent = 'Drift status as of ' + latestDriftCheckAt.toLocaleTimeString() + ' (' + ageText + ')';
}

function updateOverallBanner() {
  const banner = document.getElementById('overallBanner');
  const text = document.getElementById('bannerText');
  const reason = document.getElementById('bannerReason');

  // A drifted result only counts as an active alert while it's fresh. Without
  // this, a check that found drift once would stay the "latest" row in the
  // database indefinitely on a quiet network (nothing new ever arrives to
  // supersede it), so the banner would never have a reason to re-evaluate
  // and go back to NORMAL. Letting it expire after DRIFT_STALE_MS is what
  // actually lets the system say "normal" again once nothing new is wrong —
  // the underlying result is still visible, un-hidden, in the freshness line
  // and the feature-detail chips below, just no longer treated as current.
  const driftIsFresh = latestDriftCheckAt && (Date.now() - latestDriftCheckAt.getTime()) < DRIFT_STALE_MS;
  const driftAlertActive = latestDriftHasIssue && driftIsFresh;

  const alertActive = recentClassifierAttack || driftAlertActive;
  banner.className = 'banner ' + (alertActive ? 'alert' : 'normal');
  text.textContent = alertActive ? 'SYSTEM STATUS: ALERT' : 'SYSTEM STATUS: NORMAL';

  const reasons = [];
  if (recentClassifierAttack) reasons.push('classifier flagged non-BENIGN traffic');
  if (driftAlertActive) reasons.push('drift detected in: ' + latestDriftFeatureNames.join(', '));
  reason.textContent = reasons.length ? reasons.join(' | ') : 'No attack labels or drift detected recently';
}

function toggleDriftDetail() {
  const strip = document.getElementById('driftStrip');
  const btn = document.getElementById('driftToggleBtn');
  const isHidden = strip.style.display === 'none';
  strip.style.display = isHidden ? 'flex' : 'none';
  btn.textContent = isHidden ? 'Hide feature detail' : 'Show feature detail';
}

async function fetchJSON(url, options) {
  const res = await fetch(url, options);
  return res.json();
}

async function refreshStatus() {
  try {
    const data = await fetchJSON('/capture/status');
    const dot = document.getElementById('statusDot');
    const text = document.getElementById('statusText');
    if (data.running) {
      dot.className = 'status-dot on';
      text.textContent = 'Capturing on ' + data.interface;
    } else {
      dot.className = 'status-dot off';
      text.textContent = 'Not capturing';
    }
  } catch (e) { console.error(e); }
}

function drawChart() {
  const canvas = document.getElementById('trafficChart');
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height;
  const padding = 20;

  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = '#eaeef2';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = padding + (h - 2 * padding) * (i / 4);
    ctx.beginPath();
    ctx.moveTo(padding, y);
    ctx.lineTo(w - padding, y);
    ctx.stroke();
  }

  if (history.length < 2) return;

  const maxCount = Math.max(1, ...history.map(p => p.count));
  const stepX = (w - 2 * padding) / (HISTORY_LENGTH - 1);
  const startIdx = HISTORY_LENGTH - history.length;

  const pointAt = (i) => {
    const x = padding + (startIdx + i) * stepX;
    const y = h - padding - (history[i].count / maxCount) * (h - 2 * padding);
    return [x, y];
  };

  for (let i = 0; i < history.length - 1; i++) {
    const [x1, y1] = pointAt(i);
    const [x2, y2] = pointAt(i + 1);
    ctx.strokeStyle = (history[i].attack || history[i + 1].attack) ? '#cf222e' : '#59636e';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.stroke();
  }

  for (let i = 0; i < history.length; i++) {
    if (history[i].attack) {
      const [x, y] = pointAt(i);
      ctx.fillStyle = '#cf222e';
      ctx.beginPath();
      ctx.arc(x, y, 3.5, 0, Math.PI * 2);
      ctx.fill();
    }
  }
}

async function refreshTraffic() {
  try {
    // /predictions/summary returns all-time totals across every session —
    // that's correct for it as a shared API, but the dashboard must not
    // display those all-time numbers directly, since this view is only
    // supposed to reflect what happened from sessionStartAt onward. Used
    // here only as the raw material for computing this session's own deltas.
    const summary = await fetchJSON('/predictions/summary');
    const attackCount = Object.entries(summary.by_label)
      .filter(([label]) => label !== 'BENIGN')
      .reduce((sum, [, count]) => sum + count, 0);

    if (lastTotal === null) {
      lastTotal = summary.total;
      lastAttackCount = attackCount;
      document.getElementById('totalFlows').textContent = sessionFlowCount;
      document.getElementById('attackCount').textContent = sessionAttackCount;
      return;
    }

    const newFlows = Math.max(0, summary.total - lastTotal);
    const newAttacks = Math.max(0, attackCount - lastAttackCount);
    lastTotal = summary.total;
    lastAttackCount = attackCount;

    sessionFlowCount += newFlows;
    sessionAttackCount += newAttacks;
    document.getElementById('totalFlows').textContent = sessionFlowCount;
    document.getElementById('attackCount').textContent = sessionAttackCount;

    history.push({ count: newFlows, attack: newAttacks > 0 });
    if (history.length > HISTORY_LENGTH) history.shift();

    // "Recent" here means within the current visible chart window (~2 minutes),
    // not forever — same fix in spirit as the drift-check windowing change.
    recentClassifierAttack = history.slice(-20).some(p => p.attack);
    updateOverallBanner();

    document.getElementById('currentRate').textContent = newFlows;
    drawChart();
  } catch (e) { console.error(e); }
}

async function refreshDrift() {
  try {
    const data = await fetchJSON('/drift/recent?limit=78');
    const strip = document.getElementById('driftStrip');
    const latestRow = data.drift_metrics && data.drift_metrics[0];
    // Server timestamps are UTC (enforced via TZ=UTC in docker-compose.yml) — do not
    // assume local time here even though a prior fix did, because the underlying
    // database backend changed.
    const latestCheckAt = latestRow ? new Date(latestRow.timestamp.replace(' ', 'T') + 'Z') : null;

    // drift_metrics is a global table shared across every session — the
    // "latest" row in it may well predate this page load (e.g. a check that
    // ran, and found drift, before this tab was even opened). The live
    // dashboard is only allowed to reflect data from sessionStartAt onward,
    // so a pre-session result is treated exactly like "no check yet" rather
    // than being surfaced as this session's current status.
    //
    // A timestamp check alone is NOT enough, though: /drift/check's "since"
    // boundary (see its docstring in main.py) is read from MAX(drift_metrics
    // .timestamp) globally, with no awareness of browser sessions at all —
    // deliberately, so the drift stream survives API restarts without gaps.
    // That means the 30s auto-check (or a manual "Run Drift Check Now"
    // click) can find a backlog of >=MIN_FLOWS_FOR_DRIFT_CHECK *old* flows
    // left over from a previous session/capture run, compute real drift over
    // them, and write a brand-new row stamped with the current time — a row
    // that legitimately passes the timestamp check above despite reflecting
    // zero traffic from this session. sessionFlowCount only increments once
    // this session has actually observed a new flow via refreshTraffic(), so
    // requiring it to be >0 closes that gap: a result can't be shown as
    // "current" until this session has real traffic of its own, no matter
    // how fresh the row's own timestamp looks.
    if (!latestRow || latestCheckAt < sessionStartAt || sessionFlowCount === 0) {
      strip.innerHTML = '<span class="drift-chip">No drift check completed yet this session — click "Run Drift Check Now" above</span>';
      latestDriftHasIssue = false;
      latestDriftFeatureNames = [];
      latestDriftCheckAt = null;
      document.getElementById('driftSummary').textContent = 'No check completed yet this session';
      updateDriftFreshness();
      updateOverallBanner();
      return;
    }

    const latestTs = latestRow.timestamp;
    latestDriftCheckAt = latestCheckAt;
    updateDriftFreshness();
    const latestBatch = data.drift_metrics.filter(d => d.timestamp === latestTs);
    strip.innerHTML = '';
    for (const d of latestBatch) {
      const chip = document.createElement('span');
      chip.className = 'drift-chip' + (d.is_drifted ? ' drifted' : '');
      chip.textContent = d.feature_name + ' (' + d.value + ')';
      strip.appendChild(chip);
    }
    const driftedCount = latestBatch.filter(d => d.is_drifted).length;
    // latestCheckAt is already a correctly-parsed Date (UTC in, local out);
    // display that instead of the raw UTC string in latestTs.
    document.getElementById('driftSummary').textContent =
      driftedCount + ' / ' + latestBatch.length + ' features drifted (as of ' + latestCheckAt.toLocaleTimeString() + ')';

    latestDriftHasIssue = driftedCount > 0;
    latestDriftFeatureNames = latestBatch.filter(d => d.is_drifted).map(d => d.feature_name);
    updateOverallBanner();
  } catch (e) { console.error(e); }
}

async function startCapture() {
  const iface = document.getElementById('interfaceInput').value;
  try {
    await fetchJSON('/capture/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ interface: iface })
    });
  } catch (e) { alert('Failed to start capture: ' + e); }
  refreshStatus();
}

async function stopCapture() {
  try {
    await fetchJSON('/capture/stop', { method: 'POST' });
  } catch (e) { /* likely just "not running", ignore */ }
  refreshStatus();
}

async function runDriftCheck() {
  try {
    const result = await fetchJSON('/drift/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fallback_window_seconds: 30 })
    });
    if (result.note) {
      // Nothing new was actually checked (too few flows since last check) —
      // show that plainly instead of letting refreshDrift() silently
      // re-display the previous check's now-stale result as if it were current.
      document.getElementById('driftSummary').textContent = result.note;
      return;
    }
    refreshDrift();
  } catch (e) { alert('Drift check failed: ' + e); }
}

let autoDriftTimer = setInterval(runDriftCheck, 30000);
document.getElementById('autoDrift').addEventListener('change', (e) => {
  if (e.target.checked) {
    autoDriftTimer = setInterval(runDriftCheck, 30000);
  } else {
    clearInterval(autoDriftTimer);
  }
});

refreshStatus();
refreshTraffic();
refreshDrift();
setInterval(refreshStatus, 5000);
setInterval(refreshTraffic, 3000);
// Passive re-read of the latest check already in the database (does not
// trigger a new check) — keeps the banner in sync with whatever the /logs
// page (or another tab, or the 30s auto-check) most recently wrote, instead
// of only updating when this tab itself runs a check.
setInterval(refreshDrift, 5000);
// Ticks every second regardless of whether any new data has arrived — this
// is what actually lets a stale ALERT expire back to NORMAL on a quiet
// network: DRIFT_STALE_MS is evaluated against the clock, not against the
// next fetch, so the banner re-judges itself even if refreshDrift() keeps
// returning the exact same (aging) result.
setInterval(() => { updateDriftFreshness(); updateOverallBanner(); }, 1000);
</script>

</body>
</html>
"""
