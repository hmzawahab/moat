# Dataset provenance

Moat uses the corrected CIC-IDS2017 flow release described by Lisa Liu, Gints Engelen, Timothy Lynar, Daryl Essam, and Wouter Joosen in *Error Prevalence in NIDS datasets* (IEEE CNS 2022). The authors publish `CICIDS2017_improved.zip` through their dataset page. Keep the archive in `data_prep/downloads/`, which Git ignores. [Paper and project site](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) · [Dataset download](https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html)

The corrected release page provides a public download and attribution. Redistribution permission remains unverified. The repository ships project-authored synthetic rows for integration tests and links to the authors’ download for research use.

## Verified archive

| Field | Observed value |
| --- | --- |
| Size | 343,549,013 bytes |
| SHA-256, computed locally | `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883` |
| Members | `monday.csv`, `tuesday.csv`, `wednesday.csv`, `thursday.csv`, `friday.csv` |
| Headers | All five files share the same 91 columns. They include `id`, `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Protocol`, `Timestamp`, `Label`, and `Attempted Category`. |

Download `CICIDS2017_improved.zip` from the authors and run `shasum -a 256 data_prep/downloads/CICIDS2017_improved.zip` from the repository root to verify the local copy against this fingerprint. Preparation assigns stable demo host IDs and freezes the four data partitions before model training. [Baseline evaluation and split policy](../docs/moat-detector-baseline.md)
