"""SQLite Persistence Layer (SQLAlchemy) for Kavach AI v2 SOC Alerts & Metrics."""

import json
import os
import threading
from sqlalchemy import Boolean, Column, Float, Integer, String, Text, create_engine, func
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


class AlertRecord(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(32), unique=True, index=True, nullable=False)
    timestamp = Column(String(64), index=True, nullable=False)
    source_ip = Column(String(64), index=True, nullable=False)
    dest_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    source = Column(String(32), nullable=False)
    mesh_node = Column(String(64), nullable=False)
    prediction = Column(String(64), index=True, nullable=False)
    is_threat = Column(Boolean, index=True, nullable=False)
    severity = Column(String(16), nullable=False)
    confidence = Column(Float, nullable=False)
    latency_ms = Column(Float, nullable=False)
    blockchain_hash = Column(String(64), nullable=True)
    payload_json = Column(Text, nullable=False)


class AlertStore:
    def __init__(self, db_path: str):
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.engine = create_engine(
            f"sqlite:///{db_path}",
            connect_args={"check_same_thread": False},
        )
        Base.metadata.create_all(self.engine)
        self.SessionLocal = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)
        self._counter_lock = threading.Lock()
        with self.SessionLocal() as db:
            max_id = db.query(func.max(AlertRecord.id)).scalar()
            self._last_event_num = int(max_id or 0)

    def next_event_number(self) -> int:
        with self._counter_lock:
            with self.SessionLocal() as db:
                max_id = int(db.query(func.max(AlertRecord.id)).scalar() or 0)
            self._last_event_num = max(self._last_event_num, max_id) + 1
            return self._last_event_num

    def save_alert(self, record: dict) -> None:
        with self.SessionLocal() as db:
            row = AlertRecord(
                event_id=record["id"],
                timestamp=record["timestamp"],
                source_ip=record["source_ip"],
                dest_port=int(record["dest_port"]),
                protocol=record["protocol"],
                source=record["source"],
                mesh_node=record["mesh_node"],
                prediction=record["prediction"],
                is_threat=bool(record["is_threat"]),
                severity=record["severity"],
                confidence=float(record["confidence"]),
                latency_ms=float(record["latency_ms"]),
                blockchain_hash=record.get("blockchain_hash"),
                payload_json=json.dumps(record),
            )
            db.add(row)
            db.commit()

    def list_alerts(self, filter_type: str = "all", limit: int = 50) -> tuple[list[dict], int]:
        with self.SessionLocal() as db:
            q = db.query(AlertRecord)
            if filter_type == "threats":
                q = q.filter(AlertRecord.is_threat.is_(True))
            elif filter_type == "benign":
                q = q.filter(AlertRecord.is_threat.is_(False))
            total = q.count()
            rows = q.order_by(AlertRecord.id.desc()).limit(limit).all()
            return [json.loads(r.payload_json) for r in rows], total

    def get_runtime_stats(self) -> dict:
        with self.SessionLocal() as db:
            total = db.query(func.count(AlertRecord.id)).scalar() or 0
            threats = (
                db.query(func.count(AlertRecord.id))
                .filter(AlertRecord.is_threat.is_(True))
                .scalar()
                or 0
            )
            avg_lat = db.query(func.avg(AlertRecord.latency_ms)).scalar() or 0.0
            benign = total - threats
            return {
                "total_inferences": int(total),
                "threats_detected": int(threats),
                "benign_count": int(benign),
                "threat_rate": round((threats / total) * 100.0, 1) if total > 0 else 0.0,
                "avg_latency_ms": round(float(avg_lat), 2),
            }

    def clear_all(self) -> None:
        with self.SessionLocal() as db:
            db.query(AlertRecord).delete()
            db.commit()
