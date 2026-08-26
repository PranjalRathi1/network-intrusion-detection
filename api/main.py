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

import pandas as pd
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, text

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))
from common.scoring import load_model, normalize, score_row  # noqa: E402
from db.database import SessionLocal  # noqa: E402
from db.models import Prediction  # noqa: E402

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "models")
OUT_CSV = os.path.join(os.path.dirname(__file__), "live_flows.csv")
POLL_INTERVAL = 2.0

app = FastAPI(title="NIDS Scoring API", version="0.2.0")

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


class StartCaptureRequest(BaseModel):
    interface: str


@app.on_event("startup")
def startup():
    model, label_encoder, feature_names = load_model(MODEL_DIR)
    _state["model"] = model
    _state["label_encoder"] = label_encoder
    _state["feature_names"] = feature_names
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
            db = SessionLocal()
            try:
                for _, row in new_rows.iterrows():
                    label, confidence, missing = score_row(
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
    db = SessionLocal()
    try:
        rows = db.query(Prediction).order_by(Prediction.timestamp.desc()).limit(limit).all()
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


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": _state["model"] is not None}

