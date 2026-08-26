"""
Shared scoring logic for the NIDS project — used by both capture/live_score.py
(standalone CLI) and api/main.py (FastAPI service), so there's exactly one
verified implementation of "feature name mapping" and "score a flow row"
rather than two copies that could drift apart.

FEATURE_MAP was built by directly comparing the model's expected feature names
(feature_names.joblib, in CIC-IDS2017's original "Title Case With Spaces"
naming) against a real cicflowmeter live_flows.csv header (snake_case) — see
README Step 3 for the full story, including a cicflowmeter package bug that
had to be patched before this could even be tested.
"""

import os

import joblib
import pandas as pd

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
    keeps callers from hard-failing on a naming difference we haven't seen yet."""
    return col.strip().lower().replace(" ", "").replace("_", "").replace("/", "")


def load_model(model_dir):
    model = joblib.load(os.path.join(model_dir, "model.joblib"))
    label_encoder = joblib.load(os.path.join(model_dir, "label_encoder.joblib"))
    feature_names = joblib.load(os.path.join(model_dir, "feature_names.joblib"))
    return model, label_encoder, feature_names


def align_row(row: pd.Series, feature_names, normalized_lookup):
    """Build a feature vector (dict, in the model's expected feature names) from
    one cicflowmeter output row. Tries the explicit FEATURE_MAP first, falls
    back to loose name-normalization, and zero-fills + reports anything still
    unresolved rather than crashing or silently scoring garbage."""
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


def score_row(row: pd.Series, model, label_encoder, feature_names, normalized_lookup):
    """End-to-end: take one cicflowmeter output row, return
    (label, confidence, missing_features, feature_values).
    feature_values is returned so callers can persist it for later drift
    detection, without re-deriving it separately."""
    values, missing = align_row(row, feature_names, normalized_lookup)
    feature_df = pd.DataFrame([values], columns=feature_names)
    pred = model.predict(feature_df)[0]
    label = label_encoder.inverse_transform([pred])[0]
    confidence = float(model.predict_proba(feature_df)[0].max())
    # Convert numpy types to plain Python floats so this is JSON-serializable
    # (needed to store in the database's JSON column).
    clean_values = {k: (float(v) if v is not None else None) for k, v in values.items()}
    return label, confidence, missing, clean_values
