# Moat baseline detector evaluation

Module 2 trained a Random Forest baseline on corrected CIC-IDS2017. Isolation Forest served as an unsupervised comparison trained on benign rows. Both models used the same feature allowlist. We chose thresholds on the Thursday validation set to maximize F1, with ties resolved by lower false-positive rate and then higher threshold. The active choice and thresholds were fixed before evaluating Friday holdout. [Corrected dataset and paper](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) · [scikit-learn evaluation guidance](https://scikit-learn.org/stable/common_pitfalls.html#data-leakage)

## Frozen partitions

| Partition | Capture period | Benign | Confirmed positive |
| --- | --- | ---: | ---: |
| Train | Monday through Wednesday | 30,000 | 30,000 |
| Validation | Thursday | 38,599 | 1,401 |
| Feedback and replay | Friday before 15:30 UTC | 5,000 | 736 |
| Holdout | Friday from 15:30 UTC | 19,059 | 20,941 |

The preparer excludes 11,979 rows marked attempted or without a usable label, assigns each bidirectional conversation to one partition in archive order, and removes duplicate feature vectors. It uses stable hash-ranked sampling for bounded training and evaluation. Validation and holdout use one sampling rank across both classes. The feedback partition supplies the local replay. It contributes zero training rows. The bundle records per-class support and all exclusions, and `splits.jsonl` records the selected flow, group and feature fingerprints. The pipeline rejects overlap across the four partitions before fitting.

The feature allowlist covers duration, forward and reverse packet and byte counts, packet lengths and interarrival summaries. The replay bundle contains demo host aliases, event times and feature values. The model receives only the allowlisted numeric features. [Corrected dataset documentation](https://intrusion-detection.distrinet-research.be/CNS2022/Tools_Documentation.html)

## Results

| Split | Model | Precision | Recall | F1 | False-positive rate |
| --- | --- | ---: | ---: | ---: | ---: |
| Validation | Random Forest | 74.79% | 64.60% | 69.32% | 0.79% |
| Validation | Isolation Forest | 61.03% | 69.88% | 65.16% | 1.62% |
| Holdout | Random Forest | 98.60% | 98.58% | 98.59% | 1.54% |
| Holdout | Isolation Forest | 51.41% | 1.31% | 2.55% | 1.36% |

The Random Forest validation threshold is `0.07636382643236535`. The recorded promotion limits are recall of at least **62.60%** and a false-positive rate of at most **1.29%** on the same validation protocol. The manifest stores full precision. Promotion enforcement belongs to Module 4.

The captures have different scenarios and class prevalence. Thursday’s sample contains 3.50% positives and Friday’s holdout contains 52.35%. The holdout result describes that Friday slice. The validation result and Isolation Forest’s drop show how much performance can vary by capture period.

The measured bundle uses scikit-learn `1.9.1`, seed `42`, and model `rf-47a0f9283b4790bc`. Its split membership SHA-256 is `c61e04a008b5b02acd038e32401527dec1abc94ef99da56a44c17440032e2ba9`. See the [reproduction command](../README.md#run-the-corrected-dataset-replay).

During release preparation, we reconstructed the partitions from the pinned archive and matched the selected flow, group, and feature fingerprints against the frozen manifest. Scoring with the saved Random Forest and fixed threshold reproduced the validation and holdout results. The holdout confusion matrix contains 20,643 true positives, 298 false negatives, 294 false positives, and 18,765 true negatives.

The benchmark demo replay uses 192 rows from the prespecified feedback partition, with 96 capped rows from each class. The baseline raised one alert on that sample. The replay sample serves the demo. The evaluation tables use the separate validation and holdout partitions above.
