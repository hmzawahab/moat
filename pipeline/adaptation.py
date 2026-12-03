import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from pipeline.detector import FEATURE_NAMES, sha256
from pipeline.train import make_forest, metrics

MAX_BATCH = 64


@dataclass(frozen=True)
class AdaptationCorpus:
    train_x: np.ndarray
    train_y: np.ndarray
    validation_x: np.ndarray
    validation_y: np.ndarray
    feedback_ids: frozenset[str]
    minimum_recall: float
    maximum_fpr: float

    @classmethod
    def load(cls, directory: Path):
        manifest = json.loads((directory / "manifest.json").read_text())
        expected = manifest.get("adaptation_sha256")
        if not expected:
            return None
        path = directory / "adaptation.npz"
        if sha256(path) != expected:
            raise ValueError("Adaptation corpus failed checksum validation")
        limits = manifest["metrics"]["promotion_limits"]
        with np.load(path, allow_pickle=False) as data:
            corpus = cls(
                data["train_x"], data["train_y"], data["validation_x"], data["validation_y"],
                frozenset(data["feedback_ids"].tolist()),
                limits["minimum_recall"], limits["maximum_false_positive_rate"],
            )
        for features, labels, limit in ((corpus.train_x, corpus.train_y, 60_000),
                                        (corpus.validation_x, corpus.validation_y, 40_000)):
            if (features.shape != (len(labels), len(FEATURE_NAMES)) or labels.dtype != bool
                    or set(labels) != {False, True} or len(labels) > limit or not np.isfinite(features).all()
                    or (features < 0).any()):
                raise ValueError("Adaptation corpus is invalid")
        return corpus


def evaluate_candidate(corpus, active_model, active_threshold, reviewed, min_per_class):
    values = np.asarray([[row["features"][name] for name in FEATURE_NAMES] for row in reviewed], dtype=float)
    labels = np.asarray([row["verdict"] == "confirmed" for row in reviewed], dtype=bool)
    if not 1 <= len(labels) <= MAX_BATCH or not np.isfinite(values).all() or (values < 0).any():
        raise ValueError("Feedback batch is invalid")
    active_scores = active_model.predict_proba(corpus.validation_x)[:, 1]
    active_metrics = metrics(corpus.validation_y, active_scores, active_threshold)
    errors = int(np.count_nonzero((active_model.predict_proba(values)[:, 1] >= active_threshold) != labels))
    minimum = max(corpus.minimum_recall, active_metrics["recall"] - 0.02)
    maximum = min(corpus.maximum_fpr, active_metrics["false_positive_rate"] + 0.005)
    result = {"baseline": active_metrics, "baseline_threshold": active_threshold,
              "baseline_feedback_errors": errors, "minimum_recall": minimum,
              "maximum_false_positive_rate": maximum, "reviewed_count": len(labels)}

    def compare(model, method, validation_scores):
        scores = model.predict_proba(values)[:, 1]
        thresholds = np.unique(np.concatenate(([active_threshold], scores, np.nextafter(scores, 1.1))))
        ranked = sorted((
            (int(np.count_nonzero((scores >= cut) != labels)), abs(float(cut) - active_threshold), float(cut))
            for cut in thresholds if 0 <= cut <= 1
        ))
        best = None
        for mistakes, _, threshold in ranked:
            if mistakes >= errors:
                break
            evaluated = metrics(corpus.validation_y, validation_scores, threshold)
            accepted = evaluated["recall"] >= minimum and evaluated["false_positive_rate"] <= maximum
            candidate = {"method": method, "threshold": threshold, "candidate": evaluated,
                         "candidate_feedback_errors": mistakes, "promotable": accepted}
            if accepted:
                return candidate
            if best is None:
                best = candidate
        return best

    threshold_result = compare(active_model, "threshold", active_scores)
    if threshold_result and threshold_result["promotable"]:
        return {**result, **threshold_result}, None

    positives = int(labels.sum())
    if min(positives, len(labels) - positives) >= min_per_class:
        retrained = make_forest()
        retrained.fit(np.concatenate((corpus.train_x, values)), np.concatenate((corpus.train_y, labels)))
        comparison = compare(retrained, "retrain", retrained.predict_proba(corpus.validation_x)[:, 1])
        if comparison and comparison["promotable"]:
            return {**result, **comparison}, retrained
        threshold_result = comparison or threshold_result

    return {
        **result, **(threshold_result or {}), "promotable": False,
        "reason": "No candidate improved the approved feedback within the frozen validation limits.",
    }, None
