from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Integer, String
from sqlalchemy.sql import func

from db.database import Base


class Prediction(Base):
    __tablename__ = "predictions"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, server_default=func.now(), index=True)
    src_ip = Column(String(45))
    dst_ip = Column(String(45))
    label = Column(String(50), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    # Raw feature values for this flow (feature_name -> value), used by drift
    # detection to compare live traffic statistics against training statistics.
    # Nullable so older rows (predicted before this column existed) don't break.
    features = Column(JSON, nullable=True)


class DriftMetric(Base):
    __tablename__ = "drift_metrics"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, server_default=func.now(), index=True)  # when the check ran (batch end)
    window_start = Column(DateTime, nullable=True)  # start of the flow batch this check covered
    feature_name = Column(String(100), nullable=False)
    statistic = Column(String(50), nullable=False)
    value = Column(Float, nullable=False)
    is_drifted = Column(Boolean, default=False)
