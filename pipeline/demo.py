"""Export a synthetic demo with an alert for a scripted verdict."""

import argparse
import json
from pathlib import Path

from data_prep.prepare import prepare_synthetic
from pipeline.detector import Detector
from pipeline.train import train_and_export


def build_demo_bundle(output: Path) -> str:
    splits, provenance = prepare_synthetic()
    manifest = train_and_export(splits, provenance, "Synthetic flow fixture", output)
    detector = Detector.load(output)
    feedback = [
        (float(score), flow.flow_id)
        for flow, score in zip(detector.flows, detector.score(detector.flows), strict=True)
        if score < detector.threshold
    ]
    threshold, flow_id = max(feedback)
    manifest["synthetic_demo"] = {"calibrated_threshold": detector.threshold, "review_flow_id": flow_id}
    manifest["threshold"] = threshold
    manifest["model_version"] = f"{detector.version}-demo"
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return flow_id


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    build_demo_bundle(parser.parse_args().output)
