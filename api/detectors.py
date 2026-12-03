import hashlib
import io
from dataclasses import replace

import joblib


class DetectorRegistry:
    def __init__(self, baseline):
        self.baseline = baseline
        self.revision = baseline.revision
        self.cached = baseline

    def initialize(self, db):
        db.execute(
            "INSERT INTO detector_versions (revision, version, threshold) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (self.revision, self.baseline.version, self.baseline.threshold),
        )
        db.execute(
            "INSERT INTO detector_heads (revision, baseline, active) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (self.revision, self.baseline.version, self.baseline.version),
        )

    def head(self, db, *, lock=""):
        row = db.execute(
            "SELECT active FROM detector_heads WHERE revision = %s AND baseline = %s" + lock,
            (self.revision, self.baseline.version),
        ).fetchone()
        return row["active"]

    def version_record(self, db, version, revision=None):
        return db.execute(
            "SELECT version, threshold, artifact, artifact_sha256 FROM detector_versions "
            "WHERE revision = %s AND version = %s", (revision or self.revision, version),
        ).fetchone()

    def load(self, db, version):
        cached = self.cached
        if version == cached.version:
            return cached
        row = self.version_record(db, version)
        raw = row["artifact"]
        # Only artifacts serialized by the adaptation worker are stored in this table.
        if raw is not None and hashlib.sha256(raw).hexdigest() != row["artifact_sha256"]:
            raise ValueError("Detector version failed checksum validation")
        model = joblib.load(io.BytesIO(raw)) if raw is not None else self.baseline.model
        loaded = replace(self.baseline, version=version, threshold=row["threshold"], model=model)
        self.cached = loaded
        return loaded

    def stage(self, db, version, active, result, model):
        record = self.version_record(db, active)
        raw, checksum = record["artifact"], record["artifact_sha256"]
        if model is not None:
            buffer = io.BytesIO()
            joblib.dump(model, buffer, compress=3)
            raw = buffer.getvalue()
            checksum = hashlib.sha256(raw).hexdigest()
        db.execute(
            "INSERT INTO detector_versions (revision, version, threshold, artifact, artifact_sha256) "
            "VALUES (%s, %s, %s, %s, %s)", (self.revision, version, result["threshold"], raw, checksum),
        )
