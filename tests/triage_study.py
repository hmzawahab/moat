"""Collect blinded human triage timings from the local evaluation packets."""

import argparse
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from time import monotonic

VERDICTS = {"1": "confirmed", "2": "false_alarm", "3": "inconclusive"}
TRIAL_COLUMNS = ("participant", "group", "case_id", "condition", "verdict", "elapsed_seconds")


def design(report):
    available = [row for row in report["cases"] if row["assessment_attempted"]]
    selected = {}
    for label in ("confirmed", "false_alarm"):
        cases = sorted(row["case_id"] for row in available if row["reference_label"] == label)
        if len(cases) < 6:
            raise ValueError("The study needs six eligible cases per reference label")
        for index, case_id in enumerate(cases[:6]):
            selected[case_id] = (label, "a" if index % 2 == 0 else "b")
    return dict(sorted(selected.items()))


def show_packet(packet, condition):
    evidence = packet["evidence"]
    alert = evidence["alert"]
    print(f"\nCase {packet['case_id']} · {condition}")
    print(f"{alert['host_id']} · {alert['severity']} severity · detector score {alert['score']:.3f}")
    print(f"Selected flow {alert['flow_id']}\n{evidence['coverage']}")
    for flow in evidence["flows"]:
        print(f"{flow['flow_id']} · {flow['event_time']} · {flow['source_host_id']} → {flow['destination_host_id']}")
        print("  " + " · ".join(f"{name} {value:g}" for name, value in flow["features"].items()))
    if evidence["references"]:
        print("References provided with the case")
        for source in evidence["references"]:
            print(f"{source['source_id']} · {source['title']}")
            print(source["description"])
    if condition == "assisted":
        assistance = packet["assistance"]
        print(f"\nAssistance · {packet['assistance_status']} · {assistance['verdict']}")
        print(assistance["summary"])
        print("Cited evidence · " + ", ".join(assistance["flow_ids"] + assistance["source_ids"]))


def collect(args, assignments):
    with args.packets.open() as source:
        packets = {packet["case_id"]: packet for line in source if (packet := json.loads(line))}
    if not assignments.keys() <= packets.keys():
        raise ValueError("The packet export is missing one or more study cases")
    with args.output.open("x", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=TRIAL_COLUMNS)
        writer.writeheader()
        for case_id, (_, assisted_group) in assignments.items():
            if input("\nPress Enter to reveal the next case, or enter q to finish. ").strip().lower() == "q":
                break
            condition = "assisted" if assisted_group == args.group else "manual"
            start = monotonic()
            show_packet(packets[case_id], condition)
            answer = ""
            while answer not in VERDICTS:
                answer = input("Verdict · 1 confirmed · 2 false alarm · 3 inconclusive · q finish > ").strip().lower()
                if answer == "q":
                    return
            writer.writerow(dict(participant=args.participant, group=args.group, case_id=case_id,
                                 condition=condition, verdict=VERDICTS[answer], elapsed_seconds=round(monotonic() - start, 3)))
            target.flush()


def score(paths, assignments):
    seen = set()
    groups = {}
    timings = defaultdict(lambda: defaultdict(list))
    for path in paths:
        with path.open(newline="") as source:
            for row in csv.DictReader(source):
                participant, group, case_id = (row[key] for key in ("participant", "group", "case_id"))
                label, assisted_group = assignments[case_id]
                condition = "assisted" if group == assisted_group else "manual"
                if group not in ("a", "b") or groups.setdefault(participant, group) != group:
                    raise ValueError("A participant must use one assigned group")
                if (participant, case_id) in seen or row["condition"] != condition:
                    raise ValueError("A trial was duplicated or used the wrong condition")
                if row["verdict"] not in VERDICTS.values():
                    raise ValueError("Unexpected human verdict")
                elapsed = float(row["elapsed_seconds"])
                if not math.isfinite(elapsed) or elapsed < 0:
                    raise ValueError("Unexpected elapsed time")
                seen.add((participant, case_id))
                timings[case_id][condition].append((elapsed, row["verdict"], label))

    matched = [case for case in timings.values() if case.keys() >= {"manual", "assisted"}]
    output = {"participants": len(groups), "matched_cases": len(matched), "recorded_trials": len(seen)}
    if matched:
        for condition in ("manual", "assisted"):
            trials = [trial for case in matched for trial in case[condition]]
            output[condition] = {
                "trials": len(trials), "median_seconds": median(elapsed for elapsed, _, _ in trials),
                "reference_agreements": sum(verdict == label for _, verdict, label in trials),
                "verdicts": dict(Counter(verdict for _, verdict, _ in trials)),
            }
        output["median_paired_assisted_minus_manual_seconds"] = median(
            median(trial[0] for trial in case["assisted"]) - median(trial[0] for trial in case["manual"]) for case in matched
        )
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("--packets", type=Path, required=True)
    run.add_argument("--participant", required=True)
    run.add_argument("--group", choices=("a", "b"), required=True)
    run.add_argument("--output", type=Path, required=True)
    summarize = commands.add_parser("summarize")
    summarize.add_argument("trials", type=Path, nargs="+")
    args = parser.parse_args()
    assignments = design(json.loads(args.report.read_text()))
    if args.command == "run":
        collect(args, assignments)
    else:
        print(json.dumps(score(args.trials, assignments), indent=2))


if __name__ == "__main__":
    main()
