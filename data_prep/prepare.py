import csv
import hashlib
import heapq
import io
import json
import math
import random
import struct
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zipfile import ZipFile

from pipeline.detector import FEATURE_COLUMNS, Flow, sha256

ARCHIVE_SHA256 = "97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883"
PARTITIONS = ("train", "validation", "feedback", "holdout")
DAYS = ("monday.csv", "tuesday.csv", "wednesday.csv", "thursday.csv", "friday.csv")
FRIDAY_BOUNDARY = "2017-07-07 15:30:00"
CAPS = {"train": 30_000, "validation": 40_000, "feedback": 5_000, "holdout": 40_000}
DEMO_PER_CLASS = 96


@dataclass(frozen=True)
class Example:
    flow: Flow
    group_id: str
    feature_id: str
    label: str

    @property
    def target(self) -> int:
        return int(self.label != "BENIGN")


def digest(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=16).hexdigest()


def partition_for(member: str, timestamp: str) -> str:
    if member in DAYS[:3]:
        return "train"
    if member == DAYS[3]:
        return "validation"
    return "feedback" if timestamp < FRIDAY_BOUNDARY else "holdout"


def prepare_archive(archive: Path) -> tuple[dict[str, list[Example]], dict]:
    if sha256(archive) != ARCHIVE_SHA256:
        raise ValueError("Use the pinned corrected CIC-IDS2017 archive")
    hosts = {}
    group_owners = {}
    seen_vectors = set()
    counts = {part: Counter() for part in PARTITIONS}
    labels = {part: Counter() for part in PARTITIONS}
    samples = {part: {0: [], 1: []} for part in PARTITIONS}
    feature_struct = struct.Struct(f"!{len(FEATURE_COLUMNS)}d")
    with ZipFile(archive) as source:
        for member in DAYS:
            with source.open(member) as raw:
                reader = csv.reader(io.TextIOWrapper(raw, encoding="utf-8-sig", newline=""))
                header = next(reader)
                index = {key.strip(): i for i, key in enumerate(header)}
                value_indices = [index[field] for field in FEATURE_COLUMNS.values()]
                meta_indices = [index[key] for key in (
                    "Timestamp", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol",
                    "Label", "Attempted Category",
                )]
                for line_no, row in enumerate(reader, start=2):
                    timestamp, src, src_port, dst, dst_port, proto, label, attempt = (
                        row[i].strip() for i in meta_indices
                    )
                    part = partition_for(member, timestamp)
                    counts[part]["source_rows"] += 1
                    if not label or "attempted" in label.casefold() or attempt != "-1":
                        counts[part]["uncertain_or_attempted"] += 1
                        continue
                    try:
                        values = tuple(float(row[i]) for i in value_indices)
                        observed = datetime.fromisoformat(timestamp).replace(tzinfo=UTC)
                        if not all(math.isfinite(x) and x >= 0 for x in values):
                            raise ValueError("Unusable feature")
                    except ValueError:
                        counts[part]["invalid_values"] += 1
                        continue

                    # Treat both directions of a conversation as one group across captures.
                    first, second = sorted(((src, src_port), (dst, dst_port)))
                    group_key = bytes.fromhex(digest(f"{first}|{second}|{proto}".encode()))
                    if group_owners.setdefault(group_key, part) != part:
                        counts[part]["cross_partition_group"] += 1
                        continue
                    vector_key = hashlib.blake2b(feature_struct.pack(*values), digest_size=16).digest()
                    if vector_key in seen_vectors:
                        counts[part]["repeated_feature_vector"] += 1
                        continue
                    seen_vectors.add(vector_key)
                    labels[part][label] += 1

                    # Stable, bounded sampling. Validation/holdout combine classes by the same rank.
                    flow_key = digest(f"{member}:{line_no}".encode())
                    rank = int(flow_key, 16)
                    bucket = samples[part][int(label != "BENIGN")]
                    if len(bucket) >= CAPS[part] and rank >= -bucket[0][0]:
                        continue
                    src_alias = hosts.setdefault(src, f"host-{len(hosts) + 1:04d}")
                    dst_alias = hosts.setdefault(dst, f"host-{len(hosts) + 1:04d}")
                    example = Example(
                        Flow(f"flow-{flow_key}", observed, src_alias, dst_alias, values),
                        group_key.hex(), vector_key.hex(), label,
                    )
                    item = (-rank, example)
                    if len(bucket) < CAPS[part]:
                        heapq.heappush(bucket, item)
                    else:
                        heapq.heapreplace(bucket, item)
            print(f"Scanned {member}", flush=True)

    splits = {}
    for part, buckets in samples.items():
        ranked = sorted((entry for bucket in buckets.values() for entry in bucket), reverse=True)
        if part in ("validation", "holdout"):
            ranked = ranked[:CAPS[part]]
        splits[part] = sorted((example for _, example in ranked), key=lambda x: x.flow.flow_id)
    return splits, {
        "archive_sha256": ARCHIVE_SHA256,
        "friday_boundary_utc": FRIDAY_BOUNDARY,
        "partition_counts": {part: dict(counts[part]) for part in PARTITIONS},
        "eligible_class_counts": {part: dict(labels[part]) for part in PARTITIONS},
    }


def prepare_synthetic() -> tuple[dict[str, list[Example]], dict]:
    rng = random.Random(42)
    first = datetime(2026, 12, 1, 9, tzinfo=UTC)
    splits = {}
    for offset, part in enumerate(PARTITIONS):
        examples = []
        for n in range(300):
            unusual = n % 4 == 0
            packet_count = rng.randint(1, 10) if unusual else rng.randint(4, 45)
            size = rng.uniform(8, 120) if unusual else rng.uniform(80, 750)
            group = digest(f"synthetic:{part}:{n}".encode())
            features = (
                rng.uniform(200, 400_000) * (0.2 if unusual else 1),
                float(packet_count), float(rng.randint(0, packet_count)),
                packet_count * size, rng.uniform(0, 800) * (0.2 if unusual else 1),
                size, rng.uniform(0, 25), rng.uniform(10, 900), rng.uniform(0, 40),
            )
            examples.append(Example(
                Flow(f"flow-{group}", first + timedelta(days=offset, seconds=n),
                     f"host-{n % 7 + 1:04d}", f"host-{n % 3 + 30:04d}", features),
                group, digest(json.dumps(features).encode()), "SYNTHETIC_ANOMALY" if unusual else "BENIGN",
            ))
        splits[part] = examples
    return splits, {"generator_seed": 42}
