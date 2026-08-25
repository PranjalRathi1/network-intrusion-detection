"""
Train a network-traffic classifier on the CIC-IDS2017 dataset.

Usage:
    python train_model.py --data-dir ../data/raw --labels BENIGN DDoS

Expects one or more CIC-IDS2017 CSV files (the "MachineLearningCSV" /
flow-feature version, e.g. "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv")
placed in --data-dir. Download them yourself from the official UNB source
or a mirror (Kaggle: cicdataset/cicids2017) — this script does not fetch
the data for you.
"""

import argparse
import glob
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder


def load_dataset(data_dir: str) -> pd.DataFrame:
    csv_files = sorted(glob.glob(os.path.join(data_dir, "*.csv")))
    if not csv_files:
        sys.exit(
            f"No CSV files found in {data_dir}. Download CIC-IDS2017 CSVs "
            "and place them there first — see the README."
        )
    print(f"Found {len(csv_files)} CSV file(s):")
    for f in csv_files:
        print(f"  - {os.path.basename(f)}")

    frames = []
    for f in csv_files:
        df = pd.read_csv(f, low_memory=False)
        frames.append(df)
    full = pd.concat(frames, ignore_index=True)

    # CIC-IDS2017 CSVs ship with leading/trailing whitespace in column names
    full.columns = [c.strip() for c in full.columns]
    return full


def clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    # Replace inf values (a known artifact of this dataset) with NaN, then drop
    df = df.replace([np.inf, -np.inf], np.nan)
    before = len(df)
    df = df.dropna()
    print(f"Dropped {before - len(df)} rows containing NaN/inf values.")
    return df


def filter_labels(df: pd.DataFrame, keep_labels) -> pd.DataFrame:
    if keep_labels:
        available = df["Label"].unique().tolist()
        missing = [l for l in keep_labels if l not in available]
        if missing:
            print(f"WARNING: labels not found in data: {missing}")
            print(f"Available labels in this data: {available}")
        df = df[df["Label"].isin(keep_labels)]
    return df


def merge_labels(df: pd.DataFrame, merge_specs):
    """
    merge_specs: list of strings like "Brute Force=FTP-Patator,SSH-Patator"
    Renames every listed source label to the new combined label.
    """
    if not merge_specs:
        return df
    for spec in merge_specs:
        if "=" not in spec:
            print(f"WARNING: ignoring malformed --merge-labels entry '{spec}' (expected NEW_NAME=label1,label2)")
            continue
        new_name, sources = spec.split("=", 1)
        source_labels = [s.strip() for s in sources.split(",")]
        matched = df["Label"].isin(source_labels)
        n = matched.sum()
        df.loc[matched, "Label"] = new_name.strip()
        print(f"Merged {n} rows from {source_labels} into '{new_name.strip()}'")
    return df


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", default="../data/raw", help="Folder containing CIC-IDS2017 CSVs")
    parser.add_argument("--out-dir", default="../models", help="Where to save the trained model")
    parser.add_argument(
        "--labels", nargs="+", default=None,
        help="Subset of labels to train on, e.g. --labels BENIGN DDoS. Default: use all labels present.",
    )
    parser.add_argument(
        "--merge-labels", nargs="+", default=None,
        help=(
            "Combine multiple source labels into one, applied BEFORE --labels filtering. "
            "Format: NEW_NAME=label1,label2 (repeatable). "
            "Example: --merge-labels 'Brute Force=FTP-Patator,SSH-Patator'"
        ),
    )
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--n-estimators", type=int, default=200)
    args = parser.parse_args()

    df = load_dataset(args.data_dir)
    df = clean_dataset(df)
    df = merge_labels(df, args.merge_labels)
    df = filter_labels(df, args.labels)

    if "Label" not in df.columns:
        sys.exit("Expected a 'Label' column in the dataset — check the CSV format.")

    y_raw = df["Label"]
    X = df.drop(columns=["Label"])

    # Keep only numeric feature columns (drops any stray non-numeric columns)
    X = X.select_dtypes(include=[np.number])
    feature_names = X.columns.tolist()
    print(f"Training on {len(feature_names)} numeric features, {len(df)} rows.")
    class_counts = y_raw.value_counts()
    print(f"Class distribution:\n{class_counts}")

    low_count = class_counts[class_counts < 50]
    if not low_count.empty:
        print(
            "\nCAUTION: the following classes have fewer than 50 samples total — "
            "any precision/recall reported for them will be statistically unreliable, "
            "not a stable measure of real-world performance:"
        )
        for label, count in low_count.items():
            print(f"  - {label}: {count} samples")
        print()

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=args.n_estimators, random_state=42, n_jobs=-1, class_weight="balanced"
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print("\n=== Classification report ===")
    print(classification_report(y_test, y_pred, target_names=label_encoder.classes_))
    print("=== Confusion matrix ===")
    print(confusion_matrix(y_test, y_pred))

    os.makedirs(args.out_dir, exist_ok=True)
    joblib.dump(clf, os.path.join(args.out_dir, "model.joblib"))
    joblib.dump(label_encoder, os.path.join(args.out_dir, "label_encoder.joblib"))
    joblib.dump(feature_names, os.path.join(args.out_dir, "feature_names.joblib"))

    # Also save reference statistics for later drift detection (mean/std per feature)
    reference_stats = X_train.describe().to_dict()
    joblib.dump(reference_stats, os.path.join(args.out_dir, "reference_stats.joblib"))

    print(f"\nSaved model, label encoder, feature list, and reference stats to {args.out_dir}/")


if __name__ == "__main__":
    main()
