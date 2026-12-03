import argparse
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer

from data_prep.prepare import DEMO_PER_CLASS, PARTITIONS, prepare_archive, prepare_synthetic
from pipeline.detector import FEATURE_NAMES, sha256

SEED = 42


def arrays(examples):
    return (
        np.asarray([example.flow.features for example in examples], dtype=np.float64),
        np.asarray([example.target for example in examples], dtype=bool),
    )


def metrics(labels, scores, threshold):
    predicted = scores >= threshold
    tp = int(np.count_nonzero(predicted & labels))
    fp = int(np.count_nonzero(predicted & ~labels))
    tn = int(np.count_nonzero(~predicted & ~labels))
    fn = int(np.count_nonzero(~predicted & labels))
    return {
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn),
        "false_positive_rate": fp / (fp + tn),
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
    }


def calibrate(labels, scores):
    thresholds = np.unique(np.quantile(scores, np.linspace(0, 1, 201)))
    ranked = []
    for threshold in thresholds:
        result = metrics(labels, scores, threshold)
        ranked.append((result["f1"], -result["false_positive_rate"], float(threshold), result))
    _, _, threshold, result = max(ranked, key=lambda row: row[:3])
    return threshold, result


def make_forest():
    return make_pipeline(FunctionTransformer(np.log1p), RandomForestClassifier(
        random_state=SEED, n_estimators=64, max_depth=14, min_samples_leaf=2,
        class_weight="balanced_subsample", n_jobs=1,
    ))


def train_and_export(splits, provenance, dataset: str, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(f"Choose a new output directory: {output}")
    for part in PARTITIONS:
        if {example.target for example in splits[part]} != {0, 1}:
            raise ValueError(f"Both binary classes are required in {part}")
    for attribute in ("group_id", "feature_id"):
        seen = set()
        for part in PARTITIONS:
            values = {getattr(example, attribute) for example in splits[part]}
            if seen.intersection(values):
                raise ValueError(f"Partition leakage detected for {attribute}")
            seen.update(values)

    train_x, train_y = arrays(splits["train"])
    validation_x, validation_y = arrays(splits["validation"])
    forest = make_forest()
    comparison = make_pipeline(FunctionTransformer(np.log1p), IsolationForest(
        random_state=SEED, n_estimators=64, max_samples=min(256, int(np.count_nonzero(~train_y))), n_jobs=2,
    ))
    forest.fit(train_x, train_y)
    comparison.fit(train_x[~train_y])
    threshold, validation = calibrate(validation_y, forest.predict_proba(validation_x)[:, 1])
    comparison_threshold, comparison_validation = calibrate(
        validation_y, -comparison.score_samples(validation_x)
    )

    promotion_limits = {
        "minimum_recall": max(0.0, validation["recall"] - 0.02),
        "maximum_false_positive_rate": min(1.0, validation["false_positive_rate"] + 0.005),
    }
    # Both thresholds and the choice of active detector are settled before opening the holdout.
    holdout_x, holdout_y = arrays(splits["holdout"])
    report = {
        "active": "random_forest",
        "validation": {
            "random_forest": {"threshold": threshold, **validation},
            "isolation_forest": {"threshold": comparison_threshold, **comparison_validation},
        },
        "holdout": {
            "random_forest": metrics(holdout_y, forest.predict_proba(holdout_x)[:, 1], threshold),
            "isolation_forest": metrics(
                holdout_y, -comparison.score_samples(holdout_x), comparison_threshold
            ),
        },
        "promotion_limits": promotion_limits,
    }

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as scratch:
        bundle = Path(scratch) / "bundle"
        bundle.mkdir()
        membership = bundle / "splits.jsonl"
        split_counts = {}
        with membership.open("w") as stream:
            for part in PARTITIONS:
                split_counts[part] = dict(Counter(example.label for example in splits[part]))
                for example in splits[part]:
                    stream.write(json.dumps({
                        "partition": part, "flow_id": example.flow.flow_id,
                        "group_id": example.group_id, "feature_id": example.feature_id,
                    }, sort_keys=True) + "\n")

        demo = []
        feedback = sorted(splits["feedback"], key=lambda example: example.flow.flow_id)
        for target in (0, 1):
            eligible = [example.flow for example in feedback if example.target == target]
            demo.extend(eligible[:DEMO_PER_CLASS])
        demo.sort(key=lambda flow: (flow.event_time, flow.flow_id))
        replay = bundle / "replay.jsonl"
        replay.write_text("".join(json.dumps(flow.as_record(), sort_keys=True) + "\n" for flow in demo))
        adaptation = bundle / "adaptation.npz"
        np.savez_compressed(adaptation, train_x=train_x, train_y=train_y,
                            validation_x=validation_x, validation_y=validation_y,
                            feedback_ids=[flow.flow_id for flow in demo])

        artifact = bundle / "detector.joblib"
        joblib.dump(forest, artifact, compress=3)
        model_sha = sha256(artifact)
        manifest = {
            "format": 1, "sklearn": sklearn.__version__, "seed": SEED,
            "dataset": dataset, "features": FEATURE_NAMES, "threshold": threshold,
            "model_version": f"rf-{model_sha[:16]}", "model_sha256": model_sha,
            "replay_sha256": sha256(replay), "split_sha256": sha256(membership),
            "adaptation_sha256": sha256(adaptation),
            "split_class_counts": split_counts, "provenance": provenance, "metrics": report,
        }
        (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        bundle.rename(output)
    return manifest


def main():
    parser = argparse.ArgumentParser(description="Train and package a Moat replay detector")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path)
    source.add_argument("--synthetic", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Output directory already exists")
    if args.synthetic:
        data, provenance = prepare_synthetic()
        name = "Synthetic flow fixture"
    else:
        data, provenance = prepare_archive(args.archive)
        name = "Corrected CIC-IDS2017"
    manifest = train_and_export(data, provenance, name, args.output)
    print(json.dumps({
        "model_version": manifest["model_version"], "metrics": manifest["metrics"],
        "split_sha256": manifest["split_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()
