"""
Live packet capture + real-time scoring against the trained NIDS model.

Runs the `cicflowmeter` CLI tool as a subprocess to capture live traffic on
a given network interface and compute CICFlowMeter-style flow features
(the same feature family CIC-IDS2017 was built from), then tails its CSV
output and scores each newly-completed flow with our trained model.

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
import time

import joblib
import pandas as pd


# Explicit mapping from the model's expected feature names (CIC-IDS2017's original
# "Title Case With Spaces" column naming) to cicflowmeter's live-capture output
# columns (snake_case). Built by directly comparing feature_names.joblib against
# a real live_flows.csv header — see README Step 3 for how this was derived.
#
# "Fwd Header Length.1" is a known duplicate column that exists in the original
# CIC-IDS2017 CSVs (the dataset itself repeats this column under two names) —
# cicflowmeter only outputs it once, so we map both model feature names to the
# same source column.
FEATURE_MAP = {
    "Destination Port": "dst_port",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "tot_fwd_pkts",
    "Total Backward Packets": "tot_bwd_pkts",
    "Total Length of Fwd Packets": "totlen_fwd_pkts",
    "Total Length of Bwd Packets": "totlen_bwd_pkts",
    "Fwd Packet Length Max": "fwd_pkt_len_max",
    "Fwd Packet Length Min": "fwd_pkt_len_min",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Fwd Packet Length Std": "fwd_pkt_len_std",
    "Bwd Packet Length Max": "bwd_pkt_len_max",
    "Bwd Packet Length Min": "bwd_pkt_len_min",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Packet Length Std": "bwd_pkt_len_std",
    "Flow Bytes/s": "flow_byts_s",
    "Flow Packets/s": "flow_pkts_s",
    "Flow IAT Mean": "flow_iat_mean",
    "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max",
    "Flow IAT Min": "flow_iat_min",
    "Fwd IAT Total": "fwd_iat_tot",
    "Fwd IAT Mean": "fwd_iat_mean",
    "Fwd IAT Std": "fwd_iat_std",
    "Fwd IAT Max": "fwd_iat_max",
    "Fwd IAT Min": "fwd_iat_min",
    "Bwd IAT Total": "bwd_iat_tot",
    "Bwd IAT Mean": "bwd_iat_mean",
    "Bwd IAT Std": "bwd_iat_std",
    "Bwd IAT Max": "bwd_iat_max",
    "Bwd IAT Min": "bwd_iat_min",
    "Fwd PSH Flags": "fwd_psh_flags",
    "Bwd PSH Flags": "bwd_psh_flags",
    "Fwd URG Flags": "fwd_urg_flags",
    "Bwd URG Flags": "bwd_urg_flags",
    "Fwd Header Length": "fwd_header_len",
    "Bwd Header Length": "bwd_header_len",
    "Fwd Packets/s": "fwd_pkts_s",
    "Bwd Packets/s": "bwd_pkts_s",
    "Min Packet Length": "pkt_len_min",
    "Max Packet Length": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean",
    "Packet Length Std": "pkt_len_std",
    "Packet Length Variance": "pkt_len_var",
    "FIN Flag Count": "fin_flag_cnt",
    "SYN Flag Count": "syn_flag_cnt",
    "RST Flag Count": "rst_flag_cnt",
    "PSH Flag Count": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt",
    "URG Flag Count": "urg_flag_cnt",
    "CWE Flag Count": "cwr_flag_count",
    "ECE Flag Count": "ece_flag_cnt",
    "Down/Up Ratio": "down_up_ratio",
    "Average Packet Size": "pkt_size_avg",
    "Avg Fwd Segment Size": "fwd_seg_size_avg",
    "Avg Bwd Segment Size": "bwd_seg_size_avg",
    "Fwd Header Length.1": "fwd_header_len",  # known duplicate col in original CIC-IDS2017 CSVs
    "Fwd Avg Bytes/Bulk": "fwd_byts_b_avg",
    "Fwd Avg Packets/Bulk": "fwd_pkts_b_avg",
    "Fwd Avg Bulk Rate": "fwd_blk_rate_avg",
    "Bwd Avg Bytes/Bulk": "bwd_byts_b_avg",
    "Bwd Avg Packets/Bulk": "bwd_pkts_b_avg",
    "Bwd Avg Bulk Rate": "bwd_blk_rate_avg",
    "Subflow Fwd Packets": "subflow_fwd_pkts",
    "Subflow Fwd Bytes": "subflow_fwd_byts",
    "Subflow Bwd Packets": "subflow_bwd_pkts",
    "Subflow Bwd Bytes": "subflow_bwd_byts",
    "Init_Win_bytes_forward": "init_fwd_win_byts",
    "Init_Win_bytes_backward": "init_bwd_win_byts",
    "act_data_pkt_fwd": "fwd_act_data_pkts",
    "min_seg_size_forward": "fwd_seg_size_min",
    "Active Mean": "active_mean",
    "Active Std": "active_std",
    "Active Max": "active_max",
    "Active Min": "active_min",
    "Idle Mean": "idle_mean",
    "Idle Std": "idle_std",
    "Idle Max": "idle_max",
    "Idle Min": "idle_min",
}


def normalize(col: str) -> str:
    """Fallback loose-matching for any feature not covered by FEATURE_MAP above —
    keeps the script from hard-failing on a naming difference we haven't seen yet."""
    return col.strip().lower().replace(" ", "").replace("_", "").replace("/", "")


def load_model(model_dir):
    model = joblib.load(os.path.join(model_dir, "model.joblib"))
    label_encoder = joblib.load(os.path.join(model_dir, "label_encoder.joblib"))
    feature_names = joblib.load(os.path.join(model_dir, "feature_names.joblib"))
    return model, label_encoder, feature_names


def align_row(row: pd.Series, feature_names, normalized_lookup):
    """Build a feature vector in the exact order the model expects.
    Tries the explicit FEATURE_MAP first (verified against a real cicflowmeter
    header), then falls back to loose name-normalization for anything not yet
    mapped. Anything still unresolved gets 0 and is reported, rather than
    silently crashing or silently producing a garbage prediction."""
    values = {}
    missing = []
    for feat in feature_names:
        source_col = FEATURE_MAP.get(feat)
        if source_col is None or source_col not in row.index:
            key = normalize(feat)
            source_col = normalized_lookup.get(key)

        if source_col is not None and source_col in row.index:
            val = row[source_col]
            values[feat] = pd.to_numeric(val, errors="coerce")
        else:
            values[feat] = 0.0
            missing.append(feat)
    return values, missing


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
                values, missing = align_row(row, feature_names, normalized_lookup)
                if missing and not missing_warned:
                    print(
                        f"WARNING: {len(missing)} expected feature(s) still unmapped "
                        f"after FEATURE_MAP + normalize fallback (filled with 0): {missing[:6]}"
                        f"{'...' if len(missing) > 6 else ''}\n"
                    )
                    missing_warned = True

                # Build as a single-row DataFrame with the model's real feature names
                # (avoids sklearn's "X does not have valid feature names" warning, and
                # is safer than a plain list since column order is explicit either way).
                feature_df = pd.DataFrame([values], columns=feature_names)

                pred = model.predict(feature_df)[0]
                label = label_encoder.inverse_transform([pred])[0]
                confidence = model.predict_proba(feature_df)[0].max()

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
