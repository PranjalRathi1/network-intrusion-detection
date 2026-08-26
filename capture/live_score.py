"""
Live packet capture + real-time scoring against the trained NIDS model.

Runs the `cicflowmeter` CLI tool as a subprocess to capture live traffic on
a given network interface, then tails its CSV output and scores each newly
completed flow using the shared scoring logic in common/scoring.py.

Run `python list_interfaces.py` first to find the exact interface name your
system exposes.

Usage (needs Administrator on Windows / sudo on Linux/Mac, since live packet
capture requires elevated privileges):

    python live_score.py --interface "Wi-Fi"

Press Ctrl+C to stop.
"""

import argparse
import os
import subprocess
import sys
import time

import pandas as pd

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))
from common.scoring import load_model, normalize, score_row  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True, help="Network interface to capture on (see list_interfaces.py)")
    parser.add_argument("--model-dir", default="../models")
    parser.add_argument("--out-csv", default="live_flows.csv", help="Where cicflowmeter writes captured flows")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="Seconds between checking for new flow rows")
    args = parser.parse_args()

    model, label_encoder, feature_names = load_model(args.model_dir)
    print(f"Loaded model expecting {len(feature_names)} features: {feature_names[:5]}...")

    if os.path.exists(args.out_csv):
        os.remove(args.out_csv)  # start clean so row-counting below is reliable

    cmd = ["cicflowmeter", "-i", args.interface, "-c", args.out_csv]
    print(f"Starting live capture: {' '.join(cmd)}")
    print("(Needs Administrator/root privileges. Press Ctrl+C to stop.)\n")
    proc = subprocess.Popen(cmd)

    rows_seen = 0
    missing_warned = False
    try:
        while True:
            time.sleep(args.poll_interval)
            if not os.path.exists(args.out_csv):
                continue
            try:
                df = pd.read_csv(args.out_csv)
            except Exception:
                continue  # file may be mid-write by cicflowmeter, just retry next poll

            new_rows = df.iloc[rows_seen:]
            if new_rows.empty:
                continue

            normalized_lookup = {normalize(c): c for c in df.columns}

            for _, row in new_rows.iterrows():
                label, confidence, missing, _features = score_row(
                    row, model, label_encoder, feature_names, normalized_lookup
                )
                if missing and not missing_warned:
                    print(
                        f"WARNING: {len(missing)} expected feature(s) still unmapped "
                        f"after FEATURE_MAP + normalize fallback (filled with 0): {missing[:6]}"
                        f"{'...' if len(missing) > 6 else ''}\n"
                    )
                    missing_warned = True

                src = row.get("src_ip", "?")
                dst = row.get("dst_ip", "?")
                flag = "  <-- ATTACK" if label != "BENIGN" else ""
                print(f"[{time.strftime('%H:%M:%S')}] {src} -> {dst}  =>  {label} ({confidence:.2f}){flag}")

            rows_seen = len(df)
    except KeyboardInterrupt:
        print("\nStopping capture...")
    finally:
        proc.terminate()
        proc.wait()


if __name__ == "__main__":
    main()
