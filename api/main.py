"""
FastAPI service for the NIDS project.

Wraps the same capture + scoring pipeline verified in capture/live_score.py,
behind a real API instead of a standalone terminal script. Capture still runs
via a `cicflowmeter` subprocess writing to CSV (the approach already proven
to work) — a background thread polls that CSV the same way live_score.py did,
and scored predictions are now persisted to PostgreSQL (see db/) instead of
kept only in memory.

Run:
    cd api
    uvicorn main:app --reload

Needs Administrator/root privileges to actually start a capture (same as
live_score.py), since live packet capture requires elevated access.

Also needs PostgreSQL running and the tables created first — see README
Step 6 setup instructions, then: python -m db.init_db
"""

import os
import subprocess
import sys
import threading
import time
from datetime import timedelta

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import func, text

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))
from common.drift import compute_drift  # noqa: E402
from common.scoring import load_model, normalize, score_row  # noqa: E402
from db.database import SessionLocal  # noqa: E402
from db.models import DriftMetric, Prediction  # noqa: E402
from dashboard import DASHBOARD_HTML  # noqa: E402
from logs import LOGS_HTML  # noqa: E402

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
POLL_INTERVAL = 2.0
MIN_FLOWS_FOR_DRIFT_CHECK = 30  # see /drift/check docstring for why this exists

app = FastAPI(title="NIDS Scoring API", version="0.3.0")

# --- shared state for the background capture/scoring thread ---
_state = {
    "model": None,
    "label_encoder": None,
    "feature_names": None,
    "reference_stats": None,
    "capture_proc": None,
    "capture_thread": None,
    "stop_event": None,
    "interface": None,
    "missing_warned": False,
}


class StartCaptureRequest(BaseModel):
    interface: str


class DriftCheckRequest(BaseModel):
    # Fallback window used only for the very first check (no prior check to
    # measure "since" from). Every subsequent check automatically uses "since
    # the last check" instead, so old traffic never gets silently re-flagged
    # forever — see /drift/check for why this replaced a fixed-count lookback.
    fallback_window_seconds: int = 30


@app.on_event("startup")
def startup():
    model, label_encoder, feature_names = load_model(MODEL_DIR)
    _state["model"] = model
    _state["label_encoder"] = label_encoder
    _state["feature_names"] = feature_names
    _state["reference_stats"] = joblib.load(os.path.join(MODEL_DIR, "reference_stats.joblib"))
    print(f"Model loaded: expecting {len(feature_names)} features.")

    # Fail fast with a clear message if the database isn't reachable/set up yet,
    # rather than only discovering it on the first scored flow.
    try:
        db = SessionLocal()
        db.execute(text("SELECT 1"))
        db.close()
        print("Database connection OK.")
    except Exception as e:
        print(
            "WARNING: could not connect to the database at startup. "
            "Predictions will fail to save until this is fixed. "
            f"Error: {e}\n"
            "Check: is PostgreSQL running? Did you run `python -m db.init_db`? "
            "Does NIDS_DATABASE_URL (if set) match your actual credentials?"
        )


def _capture_loop(interface: str, stop_event: threading.Event, out_csv: str):
    cmd = ["cicflowmeter", "-i", interface, "-c", out_csv]
    proc = subprocess.Popen(cmd)
    _state["capture_proc"] = proc

    rows_seen = 0
    try:
        while not stop_event.is_set():
            time.sleep(POLL_INTERVAL)
            if not os.path.exists(out_csv):
                continue
            try:
                df = pd.read_csv(out_csv)
            except Exception:
                continue

            new_rows = df.iloc[rows_seen:]
            if new_rows.empty:
                continue

            normalized_lookup = {normalize(c): c for c in df.columns}
            db = SessionLocal()
            try:
                for _, row in new_rows.iterrows():
                    label, confidence, missing, feature_values = score_row(
                        row, _state["model"], _state["label_encoder"], _state["feature_names"], normalized_lookup
                    )
                    if missing and not _state["missing_warned"]:
                        print(f"WARNING: {len(missing)} unmapped feature(s), e.g. {missing[:5]}")
                        _state["missing_warned"] = True

                    record = Prediction(
                        src_ip=str(row.get("src_ip", "?")),
                        dst_ip=str(row.get("dst_ip", "?")),
                        label=str(label),
                        confidence=confidence,
                        features=feature_values,
                    )
                    db.add(record)
                db.commit()
            except Exception as e:
                print(f"ERROR writing predictions to database: {e}")
                db.rollback()
            finally:
                db.close()

            rows_seen = len(df)
    finally:
        proc.terminate()
        proc.wait()


@app.post("/capture/start")
def start_capture(req: StartCaptureRequest):
    if _state["capture_thread"] is not None and _state["capture_thread"].is_alive():
        raise HTTPException(status_code=400, detail="Capture already running. Call /capture/stop first.")

    stop_event = threading.Event()
    out_csv = os.path.join(os.path.dirname(__file__), f"live_flows_{int(time.time())}.csv")
    thread = threading.Thread(target=_capture_loop, args=(req.interface, stop_event, out_csv), daemon=True)
    _state["stop_event"] = stop_event
    _state["interface"] = req.interface
    _state["capture_thread"] = thread
    _state["missing_warned"] = False
    thread.start()

    return {"status": "started", "interface": req.interface}


@app.post("/capture/stop")
def stop_capture():
    if _state["capture_thread"] is None or not _state["capture_thread"].is_alive():
        raise HTTPException(status_code=400, detail="No capture is currently running.")

    _state["stop_event"].set()
    _state["capture_thread"].join(timeout=5)
    return {"status": "stopped"}


@app.get("/capture/status")
def capture_status():
    running = _state["capture_thread"] is not None and _state["capture_thread"].is_alive()
    return {"running": running, "interface": _state["interface"] if running else None}


@app.get("/predictions/recent")
def recent_predictions(limit: int = 20, offset: int = 0, label: str | None = None):
    db = SessionLocal()
    try:
        query = db.query(Prediction)
        if label:
            query = query.filter(Prediction.label == label)
        rows = query.order_by(Prediction.timestamp.desc()).offset(offset).limit(limit).all()
        items = [
            {
                "id": r.id,
                "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S") if r.timestamp else None,
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "label": r.label,
                "confidence": round(r.confidence, 4),
            }
            for r in rows
        ]
        return {"count": len(items), "predictions": items}
    finally:
        db.close()


@app.get("/predictions/summary")
def predictions_summary():
    db = SessionLocal()
    try:
        rows = db.query(Prediction.label, func.count(Prediction.id)).group_by(Prediction.label).all()
        counts = {label: count for label, count in rows}
        total = sum(counts.values())
        return {"total": total, "by_label": counts}
    finally:
        db.close()


@app.post("/drift/check")
def run_drift_check(req: DriftCheckRequest):
    """
    Compares feature statistics of flows captured SINCE THE LAST DRIFT CHECK
    against the training reference stats (models/reference_stats.joblib), and
    writes one drift_metrics row per feature.

    Deliberately time-windowed rather than "last N flows": an earlier version
    used a fixed lookback count, which meant a burst of anomalous traffic
    (e.g. a port scan) stayed inside that lookback window for a long time
    afterward on quiet networks, so every subsequent check kept re-flagging
    the same old event as if it were still happening.

    Requires at least MIN_FLOWS_FOR_DRIFT_CHECK new flows before actually
    computing anything: averaging a feature over only 1-2 flows is
    statistically meaningless and produces spurious, wildly large z-scores
    from pure sampling noise, not real drift — this was a real bug found
    right after the time-windowing fix above, not a hypothetical concern.
    If there aren't enough new flows yet, this deliberately does NOT write a
    drift_metrics row, so the "since" boundary (see below) doesn't move and
    flows keep accumulating from the same starting point across repeated
    calls until there's enough to check meaningfully, rather than resetting
    to a too-small window every time.

    The "since last check" boundary itself is read from drift_metrics
    (MAX(timestamp)) rather than a Python-process global — an in-memory
    variable was tried first and found to reset on every API restart, which
    doesn't sweep in old history (the fallback window below is narrow) but
    does silently create a coverage gap: flows between the last real check
    and the restart get skipped forever, since the next check anchors to
    "now" instead of where the last one actually left off. Reading it back
    from the table itself means a restart resumes exactly where the process
    left off, same as every other piece of state in this API since Step 6.
    """
    # Use the database's own clock (not Python's), since Prediction.timestamp
    # is generated by Postgres's NOW() — mixing a Python-side clock in here
    # risks a timezone/clock-skew mismatch that would silently break window
    # matching between predictions and drift_metrics.
    now = None
    db = SessionLocal()
    try:
        now = db.execute(text("SELECT NOW()")).scalar()
        last_check_at = db.query(func.max(DriftMetric.timestamp)).scalar()
        since = last_check_at or (now - timedelta(seconds=req.fallback_window_seconds))
        rows = (
            db.query(Prediction.features)
            .filter(Prediction.features.isnot(None))
            .filter(Prediction.timestamp > since)
            .order_by(Prediction.timestamp.desc())
            .all()
        )
        live_features = [r.features for r in rows if r.features]

        if len(live_features) < MIN_FLOWS_FOR_DRIFT_CHECK:
            return {
                "checked_flows": len(live_features),
                "features_checked": 0,
                "features_drifted": 0,
                "drifted_features": [],
                "note": (
                    f"Only {len(live_features)} new flow(s) since the last check "
                    f"(need at least {MIN_FLOWS_FOR_DRIFT_CHECK}) — waiting for more "
                    "traffic before running a statistically meaningful check."
                ),
            }

        drift_results = compute_drift(_state["reference_stats"], live_features, _state["feature_names"])

        for result in drift_results:
            db.add(
                DriftMetric(
                    window_start=since,
                    feature_name=result["feature_name"],
                    statistic=result["statistic"],
                    value=result["value"],
                    is_drifted=result["is_drifted"],
                )
            )
        db.commit()

        drifted = [r for r in drift_results if r["is_drifted"]]
        return {
            "checked_flows": len(live_features),
            "features_checked": len(drift_results),
            "features_drifted": len(drifted),
            "drifted_features": drifted,
        }
    finally:
        db.close()


@app.get("/drift/recent")
def recent_drift(limit: int = 50):
    db = SessionLocal()
    try:
        rows = db.query(DriftMetric).order_by(DriftMetric.timestamp.desc()).limit(limit).all()
        items = [
            {
                "id": r.id,
                "timestamp": r.timestamp.strftime("%Y-%m-%d %H:%M:%S") if r.timestamp else None,
                "window_start": r.window_start.strftime("%Y-%m-%d %H:%M:%S") if r.window_start else None,
                "feature_name": r.feature_name,
                "statistic": r.statistic,
                "value": r.value,
                "is_drifted": r.is_drifted,
            }
            for r in rows
        ]
        return {"count": len(items), "drift_metrics": items}
    finally:
        db.close()


@app.get("/drift/windows")
def drifted_windows():
    """
    Returns the distinct (window_start, window_end) time ranges where at
    least one feature was flagged as drifted, plus which features. Exists so
    the logs page can answer "was this specific flow part of a batch that got
    flagged?" — something a single flow's own row can't say by itself, since
    drift is a property of a batch of flows, not any one flow individually.

    Rows with a NULL window_start are excluded: these are drift_metrics
    written before window_start existed as a tracked column, so there's no
    real "start" to report and no way to reconstruct one after the fact.
    They're still fully visible via /drift/recent (the live dashboard banner
    reads that, not this), but they can never be matched to a specific flow
    here — a check with an unknown start can't say which flows it covered.
    """
    db = SessionLocal()
    try:
        rows = (
            db.query(DriftMetric)
            .filter(DriftMetric.is_drifted.is_(True))
            .filter(DriftMetric.window_start.isnot(None))
            .order_by(DriftMetric.timestamp.desc())
            .all()
        )
        windows = {}
        for r in rows:
            key = (r.window_start, r.timestamp)
            if key not in windows:
                windows[key] = []
            windows[key].append(r.feature_name)

        return {
            "windows": [
                {
                    "window_start": start.strftime("%Y-%m-%d %H:%M:%S") if start else None,
                    "window_end": end.strftime("%Y-%m-%d %H:%M:%S") if end else None,
                    "drifted_features": features,
                }
                for (start, end), features in windows.items()
            ]
        }
    finally:
        db.close()


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    return DASHBOARD_HTML


@app.get("/logs", response_class=HTMLResponse)
def logs_page():
    return LOGS_HTML


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": _state["model"] is not None}

