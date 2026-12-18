# Moat local evaluation

The evaluation on December 3, 2026 reproduced the Random Forest detector’s frozen benchmark and exercised the investigation workflow on a deterministic roster of alerts. The detector used corrected CIC-IDS2017. The local demo fixture uses project-authored synthetic flows. [Dataset provenance](../data_prep/README.md) · [Baseline and partition policy](moat-detector-baseline.md)

## Detector

The run matched the regenerated Friday holdout flow, conversation, and feature fingerprints to the frozen ledger. It scored all 40,000 rows with `rf-47a0f9283b4790bc` and the threshold selected on Thursday validation, `0.07636382643236535`.

| Actual class | Predicted benign | Predicted positive |
| --- | ---: | ---: |
| Benign | 18,765 | 294 |
| Positive | 298 | 20,643 |

| Precision | Recall | F1 | False-positive rate |
| ---: | ---: | ---: | ---: |
| 98.60% | 98.58% | 98.59% | 1.54% |

These figures describe the held-out Friday slice. Thursday validation reached 69.32% F1 and 0.79% false-positive rate. Both capture periods and class distributions differed. [Complete baseline results](moat-detector-baseline.md#results)

## Investigation workflow

The release runner selected 25 detector alerts with a confirmed positive dataset label and 25 with a benign label. It ranked IDs within each class by SHA-256 with seed `moat-release-v1` and simulated an unavailable primary flow on five cases in each class. The roster was selected after workflow development from an already frozen detector holdout.

| Scenario | Cases | Observed result | Median workflow time |
| --- | ---: | --- | ---: |
| Evidence available | 40 | 40 complete. Each ran all five expected reads and cited the primary flow and a retrieved reference. | 0.893 s |
| Primary flow unavailable | 10 | 10 partial. Each returned an inconclusive assessment without asserting a flow citation. | 0.821 s |

The runner used PostgreSQL, the local API, the read-only Synapse MCP tools, and the Chroma reference index. A deterministic assessment probe exercised citation validation and always abstained. Timing covers the local investigation call with four cases allowed in flight.

## Live NVIDIA NIM assessment

The live run used the same 50-case roster and the existing `nvidia/nemotron-3.5-lightning-30b-a3b` configuration. It called NIM on the 40 cases with a primary flow. All 10 simulated missing-flow cases returned partial with an inconclusive verdict before an inference request.

| Dataset reference label | Confirmed | False alarm | Inconclusive | Rejected by Moat validation |
| --- | ---: | ---: | ---: | ---: |
| Confirmed positive | 0 | 0 | 16 | 4 |
| Benign | 0 | 0 | 17 | 3 |

All 33 accepted assessments cited at least one flow and one source. Moat rejected six responses that proposed a simulated action without meeting the corroboration rules and one that mentioned a technique without a supported hypothesis. Zero of 40 cases produced a matching decisive verdict, and agreement among decisive verdicts is undefined because there were zero. The replay contains sampled aggregate flows and lacks independent corroborating logs. Technique agreement remains unmeasured because the roster has no independent technique reference labels.

The median workflow time was 7.807 seconds for cases with an inference request and 0.390 seconds for missing-flow cases. These timings include application checks and any wait for the paced trial calls. The study below measures reviewer decision time separately.

## Reproduce

Download the archive from the dataset authors, build the pinned bundle, and supply a fresh disposable PostgreSQL database with `DATABASE_URL`. The evaluation runner requires an empty database and creates replay state in it.

```sh
uv run --group detector --locked python -m pipeline.train \
  --archive data_prep/downloads/CICIDS2017_improved.zip \
  --output data_prep/artifacts/cic-ids2017-v1
uv run --all-groups --locked python -m tests.release_evaluation \
  --archive data_prep/downloads/CICIDS2017_improved.zip \
  --baseline data_prep/artifacts/cic-ids2017-v1 \
  --output data_prep/artifacts/release/evaluation
```

The frozen split ledger SHA-256 is `c61e04a008b5b02acd038e32401527dec1abc94ef99da56a44c17440032e2ba9`. The case roster SHA-256 is `fc43960b0b14da8695a59563b14d65bf00c8b768b90842f47d1bd72991f9da2f`. The runner saves the roster and per-case measurements in the ignored artifacts directory.

For live evaluation, add `--live-nvidia`, supply `NVIDIA_API_KEY`, and use a fresh UTF-8 database and output directory such as `data_prep/artifacts/release/nim-evaluation`. This mode uses the existing Moat prompt and validation rules. It sends the normalized flow aggregates, host aliases, replay metadata, and retrieved reference excerpts to NIM. Ground-truth labels and raw network addresses stay local. The 10 missing-flow cases stop before inference. [NVIDIA NIM API reference](https://build.nvidia.com/nvidia/nemotron-3.5-lightning-30b-a3b/apireference)

## Human triage timing study

The live evaluation writes 40 local case packets. The study picks six confirmed and six benign cases by their stable case IDs and hides the reference labels from reviewers. Assign reviewers evenly to groups A and B. Both groups see the same cases and the same evidence in the same order. Each reviewer sees six cases with the saved model assessment and six with evidence alone. The other group receives the complementary assignment for each case. [NIST guidance on blocking by case](https://www.itl.nist.gov/div898/handbook/pri/section3/pri332.htm)

Use reviewer codes and the same instructions for both groups. `run` times each decision from packet reveal to verdict submission. The assessment is precomputed, so the timer measures reviewer decision time. `summarize` uses cases that have observations in both conditions and reports medians, the median paired time difference, reference agreement, and abstentions. Human timing remains pending reviewer sessions.

```sh
study=data_prep/artifacts/release/nim-evaluation
uv run python -m tests.triage_study --report "$study/report.json" run \
  --packets "$study/study-cases.jsonl" --participant reviewer-a --group a --output "$study/reviewer-a.csv"
uv run python -m tests.triage_study --report "$study/report.json" run \
  --packets "$study/study-cases.jsonl" --participant reviewer-b --group b --output "$study/reviewer-b.csv"
uv run python -m tests.triage_study --report "$study/report.json" summarize \
  "$study/reviewer-a.csv" "$study/reviewer-b.csv"
```
