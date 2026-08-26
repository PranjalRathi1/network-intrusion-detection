"""
FastAPI service for the NIDS project.

Wraps the same capture + scoring pipeline verified in capture/live_score.py,
behind a real API instead of a standalone terminal script. Capture still runs
via a `cicflowmeter` subprocess writing to CSV (the approach already proven
to work) — a background thread polls that CSV the same way live_score.py did,
and scored predictions are kept in memory and exposed via endpoints.

Run:
    cd api
    uvicorn main:app --reload

Needs Administrator/root privileges to actually start a capture (same as
live_score.py), since live packet capture requires elevated access.

Note: predictions are currently stored in memory only (lost on restart).
PostgreSQL logging is the next step (Step 6) — this in-memory version exists
so the API shape can be built and tested first, independent of the database.
"""

import os
import subprocess
import sys
import threading
import time
from collections import deque

import pandas as pd
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))
from common.scoring import load_model, normalize, score_row  # noqa: E402

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
OUT_CSV = os.path.join(os.path.dirname(__file__), "live_flows.csv")
POLL_INTERVAL = 2.0
MAX_HISTORY = 500  # in-memory cap; PostgreSQL will remove this limit in Step 6

app = FastAPI(title="NIDS Scoring API", version="0.1.0")

# --- shared state for the background capture/scoring thread ---
_state = {
    "model": None,
    "label_encoder": None,
    "feature_names": None,
    "capture_proc": None,
    "capture_thread": None,
    "stop_event": None,
    "interface": None,
    "missing_warned": False,
}
_predictions = deque(maxlen=MAX_HISTORY)
_lock = threading.Lock()


class StartCaptureRequest(BaseModel):
    interface: str


@app.on_event("startup")
def startup():
    model, label_encoder, feature_names = load_model(MODEL_DIR)
    _state["model"] = model
    _state["label_encoder"] = label_encoder
    _state["feature_names"] = feature_names
    print(f"Model loaded: expecting {len(feature_names)} features.")


def _capture_loop(interface: str, stop_event: threading.Event):
    if os.path.exists(OUT_CSV):
        os.remove(OUT_CSV)

    cmd = ["cicflowmeter", "-i", interface, "-c", OUT_CSV]
    proc = subprocess.Popen(cmd)
    _state["capture_proc"] = proc

    rows_seen = 0
    try:
        while not stop_event.is_set():
            time.sleep(POLL_INTERVAL)
            if not os.path.exists(OUT_CSV):
                continue
            try:
                df = pd.read_csv(OUT_CSV)
            except Exception:
                continue

            new_rows = df.iloc[rows_seen:]
            if new_rows.empty:
                continue

            normalized_lookup = {normalize(c): c for c in df.columns}

            for _, row in new_rows.iterrows():
                label, confidence, missing = score_row(
                    row, _state["model"], _state["label_encoder"], _state["feature_names"], normalized_lookup
                )
                if missing and not _state["missing_warned"]:
                    print(f"WARNING: {len(missing)} unmapped feature(s), e.g. {missing[:5]}")
                    _state["missing_warned"] = True

                record = {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": str(row.get("src_ip", "?")),
                    "dst_ip": str(row.get("dst_ip", "?")),
                    "label": str(label),
                    "confidence": round(confidence, 4),
                }
                with _lock:
                    _predictions.append(record)

            rows_seen = len(df)
    finally:
        proc.terminate()
        proc.wait()


@app.post("/capture/start")
def start_capture(req: StartCaptureRequest):
    if _state["capture_thread"] is not None and _state["capture_thread"].is_alive():
        raise HTTPException(status_code=400, detail="Capture already running. Call /capture/stop first.")

    stop_event = threading.Event()
    thread = threading.Thread(target=_capture_loop, args=(req.interface, stop_event), daemon=True)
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
def recent_predictions(limit: int = 20):
    with _lock:
        items = list(_predictions)[-limit:]
    return {"count": len(items), "predictions": list(reversed(items))}


@app.get("/predictions/summary")
def predictions_summary():
    with _lock:
        items = list(_predictions)
    counts = {}
    for p in items:
        counts[p["label"]] = counts.get(p["label"], 0) + 1
    return {"total": len(items), "by_label": counts}


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": _state["model"] is not None}
