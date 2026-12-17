# Literature comparison

The following work is relevant to MIRAGE's provenance-based attribution, attack investigation, evaluation methodology, and graph analysis.

## Summary table

| Work | Task and method | Published result / contribution | Comparability with MIRAGE |
|---|---|---|---|
| **MIRAGE (this prototype)** | Cross-campaign Random Forest attribution, resource-mediated path analysis, static graph removal, intervention gating, separate synthetic PPO simulation | P1 aggregate RF: AP 0.5047, ROC-AUC 0.9402, F1 0.1228, BA 0.8191, P@5% 0.0405, R@5% 0.7029. Graph-context RF: AP 0.3821, ROC-AUC 0.9606. P2 source-label precision varies by fold and K. V4 sampled static disconnection: 99.33% and 100% for two candidates. P3 strict gate: 1.06% malicious capture, 0% observed benign false actions, 97.76% abstention. Synthetic PPO: 2.5% compromise, 72.5% containment, 25% attacker survival, 100% benign false termination. | Prototype's own metrics cover different tasks and cannot be merged into one score. |
| **ORTHRUS (USENIX Security 2025)** | Spatio-temporal GNN for node-level detection followed by dependency-based attack-path reconstruction | ORTHRUS-full on E3-THEIA: TP=48, FP=11, FN=70, precision=0.81, MCC=0.57. ORTHRUS-ano: TP=8, FP=0, FN=110, precision=1.00, MCC=0.26. | Same broad dataset family and node-attribution problem, but different split, labels, graph processing, and evaluation population/metrics. |
| **MotifTrace (Cybersecurity 2026)** | Temporal motif embedding, automatic stage discovery, PathRank and cross-stage path reconstruction | Single-stage Micro-F1: 0.93 Browser Extension, 0.90 Firefox Backdoor, 0.91 Pine Backdoor. Average multi-stage Macro-F1 across six campaigns: 0.88. | Path/edge investigation task; not directly comparable with MIRAGE node-level AP or P2 source-label precision. Strong prior art for temporal motif and provenance-path reconstruction. |
| **PIDSMaker (ACM KDD 2026)** | Open framework for consistent construction and evaluation of provenance-based IDSs | The framework consolidates systems, datasets, ground-truth options, and common evaluation workflows. The v6.0.0 December 2026 release reports 18 systems tuned across nine datasets. | A benchmark framework, not one detector. Particularly relevant for reproducing splits and comparing systems fairly. |
| **SDTED (Computers & Security 2025)** | Structure and Depth Preserving Tree Edit Distance for provenance graph comparison | Provides a causality-aware structural similarity measure for reconstructed attack graphs. | Relevant to future graph-level evaluation of MIRAGE V4, not a directly comparable detector AP/F1 result. |

## Important interpretation

These results are not a common leaderboard:

- MIRAGE P1 uses its current sampled attack-window evaluation and reports benign process FPR separately.
- ORTHRUS reports thresholded attribution metrics under its published benchmark setup.
- MotifTrace reports edge/path and multi-stage reconstruction metrics.
- PIDSMaker is a benchmark framework and exposes multiple systems and protocols.
- SDTED evaluates graph similarity rather than detection.

It would therefore be incorrect to say that MIRAGE's AP of 0.5047 is directly higher or lower than ORTHRUS precision of 0.81, or to rank those numbers as if they measured the same quantity.

## What the literature means for MIRAGE

### ORTHRUS

ORTHRUS is the closest comparison for P1. It combines a spatio-temporal GNN with dependency analysis and explicitly addresses Quality of Attribution (QoA), the usefulness of alerts to a human investigator. MIRAGE's Random Forest baseline is simpler and has lower top-ranked precision in the reported experiment. The correct next step is a fair benchmark run with matching data population, labels, and evaluation protocol.

Paper: https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang

Official code: https://github.com/ubc-provenance/orthrus

### MotifTrace

MotifTrace is important prior art for P2. It already combines temporal motif representations, automatic attack-stage discovery, and causal path ranking on campaigns that include THEIA Browser Extension and Firefox Backdoor. Therefore, merely constructing resource-mediated paths is not by itself a sufficient novelty claim.

A possible MIRAGE distinction to investigate is the evaluation and selection of defensive interventions while explicitly measuring time-respecting path disruption, benign dependency impact, and uncertainty.

Paper: https://doi.org/10.1186/s42400-026-00651-x

### PIDSMaker

PIDSMaker highlights that provenance IDS results can be difficult to compare because published work uses different preprocessing, data splits, ground-truth labels, and metrics. This is especially relevant to MIRAGE's missing April training dates and sampled benign data.

Paper: https://doi.org/10.1145/3770855.3817514

Framework: https://github.com/ubc-provenance/PIDSMaker

### SDTED

SDTED is relevant because static disconnected-pair counts do not fully capture how much an attack graph's causal structure changes. A future MIRAGE evaluation could use causality-preserving graph comparison metrics alongside time-respecting reachability and benign-workload impact.

Paper: https://doi.org/10.1016/j.cose.2025.104578

## References

1. B. Jiang et al. "ORTHRUS: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems." 34th USENIX Security Symposium, 2025.
2. C. Chen et al. "MotifTrace: multi-stage attack investigation via automated stage discovery and path reconstruction on provenance graphs." *Cybersecurity*, 9, 241 (2026).
3. T. Bilot, B. Jiang, and T. Pasquier. "PIDSMaker: Building and Evaluating Provenance-based Intrusion Detection Systems." ACM SIGKDD 2026.
4. M. Suarez-Roman and J. Tapiador. "Attack structure matters: Causality-preserving metrics for Provenance-based Intrusion Detection Systems." *Computers & Security*, 157 (2025), 104578.
