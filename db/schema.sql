-- Reference schema for the NIDS project's PostgreSQL database.
-- This file is documentation/reference — the actual tables are created via
-- SQLAlchemy in db/init_db.py (run that script, don't run this file manually,
-- unless you specifically want to create the tables by hand instead).

-- Every scored network flow gets one row here.
CREATE TABLE IF NOT EXISTS predictions (
    id SERIAL PRIMARY KEY,
    "timestamp" TIMESTAMP NOT NULL DEFAULT NOW(),
    src_ip VARCHAR(45),
    dst_ip VARCHAR(45),
    label VARCHAR(50) NOT NULL,
    confidence FLOAT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_predictions_timestamp ON predictions ("timestamp");
CREATE INDEX IF NOT EXISTS idx_predictions_label ON predictions (label);

-- Drift-check results get written here periodically (Step 7).
-- One row per (feature, statistic) computed at a point in time — e.g.
-- feature_name='Flow Duration', statistic='ks_statistic', value=0.42.
CREATE TABLE IF NOT EXISTS drift_metrics (
    id SERIAL PRIMARY KEY,
    "timestamp" TIMESTAMP NOT NULL DEFAULT NOW(),
    feature_name VARCHAR(100) NOT NULL,
    statistic VARCHAR(50) NOT NULL,
    value FLOAT NOT NULL,
    is_drifted BOOLEAN DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_drift_metrics_timestamp ON drift_metrics ("timestamp");
