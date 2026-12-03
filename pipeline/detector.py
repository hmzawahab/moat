import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import sklearn

FEATURE_COLUMNS = {
    "duration_us": "Flow Duration",
    "forward_packets": "Total Fwd Packet",
    "reverse_packets": "Total Bwd packets",
    "forward_bytes": "Total Length of Fwd Packet",
    "reverse_bytes": "Total Length of Bwd Packet",
    "packet_length_mean": "Packet Length Mean",
    "packet_length_std": "Packet Length Std",
    "interarrival_mean_us": "Flow IAT Mean",
    "interarrival_std_us": "Flow IAT Std",
}
FEATURE_NAMES = tuple(FEATURE_COLUMNS)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@dataclass(frozen=True)
class Flow:
    flow_id: str
    event_time: datetime
    source_host_id: str
    destination_host_id: str
    features: tuple[float, ...]

    def as_record(self) -> dict:
        return {
            "flow_id": self.flow_id,
            "event_time": self.event_time.isoformat(),
            "source_host_id": self.source_host_id,
            "destination_host_id": self.destination_host_id,
            "features": dict(zip(FEATURE_NAMES, self.features, strict=True)),
        }


@dataclass(frozen=True)
class Detector:
    version: str
    dataset: str
    revision: str
    threshold: float
    model: object
    flows: tuple[Flow, ...]

    @classmethod
    def load(cls, directory: Path) -> "Detector":
        # This directory is deployment configuration. Load only our own bundles.
        metadata = json.loads((directory / "manifest.json").read_text())
        model_path = directory / "detector.joblib"
        replay_path = directory / "replay.jsonl"
        if (
            metadata["format"] != 1
            or metadata["sklearn"] != sklearn.__version__
            or tuple(metadata["features"]) != FEATURE_NAMES
            or sha256(model_path) != metadata["model_sha256"]
            or sha256(replay_path) != metadata["replay_sha256"]
        ):
            raise ValueError("Detector bundle failed version or checksum validation")

        flows = []
        with replay_path.open() as stream:
            for line in stream:
                row = json.loads(line)
                flows.append(Flow(
                    row["flow_id"], datetime.fromisoformat(row["event_time"]),
                    row["source_host_id"], row["destination_host_id"],
                    tuple(row["features"][name] for name in FEATURE_NAMES),
                ))
        if not flows or len({flow.flow_id for flow in flows}) != len(flows):
            raise ValueError("Replay bundle requires distinct flows")
        if any(flow.event_time.utcoffset() is None for flow in flows):
            raise ValueError("Replay times require an offset")
        flows.sort(key=lambda flow: (flow.event_time, flow.flow_id))
        return cls(
            metadata["model_version"], metadata["dataset"], metadata["replay_sha256"],
            metadata["threshold"], joblib.load(model_path), tuple(flows),
        )

    def score(self, flows: tuple[Flow, ...]) -> np.ndarray:
        values = np.asarray([flow.features for flow in flows], dtype=np.float64)
        return self.model.predict_proba(values)[:, 1]

    def severity(self, score: float) -> str:
        confidence = self.threshold + 0.65 * (1 - self.threshold)
        if score >= confidence:
            return "high"
        if score >= self.threshold + 0.30 * (1 - self.threshold):
            return "medium"
        return "low"
