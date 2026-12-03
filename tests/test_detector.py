import json
from dataclasses import replace

import pytest

from data_prep.prepare import PARTITIONS, partition_for, prepare_synthetic
from pipeline.detector import FEATURE_NAMES, Detector
from pipeline.train import train_and_export


def test_partition_boundary_and_feature_allowlist():
    assert partition_for("monday.csv", "2017-07-03 12:00:00") == "train"
    assert partition_for("thursday.csv", "2017-07-06 12:00:00") == "validation"
    assert partition_for("friday.csv", "2017-07-07 15:29:59.999999") == "feedback"
    assert partition_for("friday.csv", "2017-07-07 15:30:00") == "holdout"
    assert set(FEATURE_NAMES).isdisjoint({"label", "target", "event_time", "flow_id", "source_host_id"})


@pytest.mark.parametrize("field", ["group_id", "feature_id"])
def test_training_rejects_leaking_partitions(tmp_path, field):
    data, meta = prepare_synthetic()
    data["validation"][0] = replace(data["validation"][0], **{field: getattr(data["train"][0], field)})
    with pytest.raises(ValueError, match=f"Partition leakage detected for {field}"):
        train_and_export(data, meta, "fixture", tmp_path / "detector")


def test_bundle_is_repeatable_and_only_replays_feedback(tmp_path):
    data, meta = prepare_synthetic()
    first_dir, second_dir = tmp_path / "a", tmp_path / "b"
    one = train_and_export(data, meta, "fixture", first_dir)
    two = train_and_export(*prepare_synthetic(), "fixture", second_dir)
    assert one == two
    detector = Detector.load(first_dir)
    assert detector.flows == Detector.load(second_dir).flows
    assert detector.score(detector.flows).tolist() == Detector.load(second_dir).score(detector.flows).tolist()
    members = [json.loads(line) for line in (first_dir / "splits.jsonl").read_text().splitlines()]
    assert {row["partition"] for row in members} == set(PARTITIONS)
    feedback = {row["flow_id"] for row in members if row["partition"] == "feedback"}
    replay = (first_dir / "replay.jsonl").read_text().splitlines()
    assert all(json.loads(row)["flow_id"] in feedback and "label" not in row for row in replay)
    (first_dir / "replay.jsonl").write_text("\n")
    with pytest.raises(ValueError, match="checksum"):
        Detector.load(first_dir)
