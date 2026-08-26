"""
Drift detection: compares live traffic's feature statistics against the
training data's feature statistics (models/reference_stats.joblib) to flag
when live traffic looks statistically different from what the model was
trained on — independent of what the classifier predicts.

Why this approach instead of a full two-sample test (e.g. Kolmogorov-Smirnov)
or the Evidently AI library (already in requirements.txt): a true two-sample
test needs access to the original raw training samples, not just summary
statistics. We only saved aggregate stats (mean/std/percentiles via
X_train.describe()) in Step 2, not a raw sample, to keep the model artifacts
small. Re-deriving a stored sample now would mean re-touching the training
pipeline and re-shipping a chunk of the dataset with the model — a real cost
for a fairly incremental accuracy gain over this simpler check.

Instead, this uses a standardized mean-deviation check (a z-score): for each
feature, how many training standard deviations away is the live batch's mean
from the training mean? This is a legitimate, widely-used lightweight drift
signal (conceptually similar to what's sometimes called a "univariate mean
shift" check), cheap to compute, easy to explain, and requires nothing more
than what Step 2 already saved. It will not catch every kind of distribution
change (e.g. a shape change with the same mean), which is a real, documented
limitation worth stating plainly rather than overselling this as equivalent
to a full statistical test like KS or PSI.
"""

import numpy as np

# A live batch mean this many training-std-devs away from the training mean
# is flagged as drifted. 3.0 is a common default (like a basic control-chart
# threshold) — flags genuinely unusual shifts without being trigger-happy on
# ordinary sampling noise.
Z_SCORE_THRESHOLD = 3.0


def compute_drift(reference_stats: dict, live_features: list[dict], feature_names: list[str]) -> list[dict]:
    """
    reference_stats: the dict loaded from models/reference_stats.joblib
                      (per-feature: count, mean, std, min, 25%, 50%, 75%, max)
    live_features: list of per-flow feature dicts (each: {feature_name: value, ...}),
                   e.g. pulled from recent Prediction.features rows
    feature_names: the model's full ordered feature list, so every feature gets
                    a result even if some are constant/all-zero in this batch

    Returns a list of dicts, one per feature, ready to insert into drift_metrics:
        {"feature_name": ..., "statistic": "z_score", "value": ..., "is_drifted": ...}
    """
    if not live_features:
        return []

    results = []
    for feat in feature_names:
        ref = reference_stats.get(feat)
        if ref is None:
            continue  # feature wasn't in training stats for some reason; skip rather than guess

        ref_mean = ref.get("mean")
        ref_std = ref.get("std")
        if ref_mean is None or ref_std is None:
            continue

        live_values = [row[feat] for row in live_features if feat in row and row[feat] is not None]
        if not live_values:
            continue

        live_mean = float(np.mean(live_values))

        # Guard against a zero (or near-zero) reference std, which would make
        # any live value look like infinite drift — treat as "no meaningful
        # variation to compare against" rather than a false drift signal.
        if ref_std < 1e-9:
            z_score = 0.0
        else:
            z_score = abs(live_mean - ref_mean) / ref_std

        results.append(
            {
                "feature_name": feat,
                "statistic": "z_score",
                "value": round(z_score, 4),
                "is_drifted": bool(z_score > Z_SCORE_THRESHOLD),
            }
        )

    return results
