# Comparing MIRAGE with recent provenance research

I present MIRAGE in comparison to related recent published papers.

| Work / prototype | Main task and techniques | Dataset | Results and statistics | Comparability |
|---|---|---|---|---|
| **MIRAGE — my research prototype (2026)** | I investigate cross-campaign provenance attribution, missing-telemetry robustness, resource-mediated process-path investigation, static counterfactual graph analysis, intervention safety and synthetic PPO cyber-deception. My empirical track uses engineered features and Random Forests; PPO is a separate synthetic Gymnasium environment. | PIDSMaker THEIA_E3 (Browser Extension and Firefox Backdoor), plus my separate synthetic simulator. | **P1:** aggregate RF mean AP 0.5047, ROC-AUC 0.9402, F1 0.1228, BA 0.8191; graph-context RF AP 0.3821, ROC-AUC 0.9606. **Missing telemetry:** aggregate AP 0.5047 → 0.0402 at 70% event loss. **P2:** labelled-source precision at K=10/25/50: Fold 1 = 1.00/0.76/0.48; Fold 2 = 0.00/0.32/0.64. **V4:** 99.33% and 100% disconnection for two 300-pair candidate samples. **P3:** strict gate 1.06% malicious capture, 0% observed benign false actions, 97.76% abstention. **PPO v2:** 2.5% compromise, 72.5% containment, 25% attacker survival, 100% benign false termination. | I group the components as one prototype, but their metrics are task-specific. P1 uses sampled attack-window nodes and separate benign FPR; P2 lacks complete edge-level ground truth; V4 is static graph reachability rather than real containment; P3's strict gate abstains excessively; PPO is synthetic and I could not recover its exact v2 generating source. |
| **ORTHRUS-full (2025)** | Spatio-temporal GNN and dependency-based attack-path reconstruction for node-level attribution. | DARPA TC E3 THEIA. | TP=48, FP=11, TN=699,166, FN=70; precision=0.81; MCC=0.57. | The published node-level attribution evaluation uses a broader standard test population and thresholded decisions; it is not directly comparable with my sampled attack-window AP. |
| **ORTHRUS-ano (2025)** | Anomaly-only ORTHRUS variant. | DARPA TC E3 THEIA. | TP=8, FP=0, TN=699,177, FN=110; precision=1.00; MCC=0.26. | This reports high precision with lower capture; it is not directly comparable with my MIRAGE AP. |
| **MotifTrace (2026)** | Temporal motif embeddings, automatic attack-stage discovery and multi-stage path reconstruction. | Six campaigns, including THEIA Browser Extension, Firefox Backdoor and Pine Backdoor. | Single-stage Micro-F1: 0.93 Browser Extension, 0.90 Firefox Backdoor and 0.91 Pine Backdoor; average multi-stage Macro-F1=0.88. | MotifTrace evaluates edge-level/path reconstruction rather than my full MIRAGE task. I use it as relevant prior work for attack-path investigation. |
| **PIDSMaker leaderboard v1 (2026)** | Standardised provenance/network IDS benchmarking, preprocessing, labels, metrics, tuning and reproducibility. | Nine datasets, including THEIA_E3. | Mean ADP across nine datasets: Velox + SPIDER=0.713; ORTHRUS=0.700; Velox=0.614. | ADP is a benchmark-specific metric, not my MIRAGE AP/F1. The leaderboard's tuned values use test labels and should be interpreted as an optimistic tuned benchmark. |
| **SDTED (2025)** | Causality-preserving graph-structure evaluation using Structure and Depth Preserving Tree Edit Distance. | DARPA Engagement attack scenarios. | Introduces a graph-structure similarity measure; no directly comparable detector AP/F1 score. | I include SDTED as a methodological comparator for provenance-graph reconstruction quality, not as a detector result. |


## Where MIRAGE contributes something additional

| Research capability | ORTHRUS | MotifTrace | PIDSMaker | SDTED | MIRAGE |
|---|---|---|---|---|---|
| Provenance-based threat attribution | Yes | Yes — multi-stage attack-path reconstruction | Yes — provenance IDS benchmarking | — | Yes |
| Cross-campaign evaluation | Reported | Reported across campaigns | Multi-dataset | — | Yes |
| Missing-telemetry degradation experiments | Not established in this comparison | Not established in this comparison | Not established in this comparison | — | Yes |
| Resource-mediated path investigation | Dependency-based attribution | Multi-stage paths | Detection benchmark; not a path-investigation result | — | Yes |
| Counterfactual graph node-removal analysis | Not established in this comparison | Not established in this comparison | Not established in this comparison | Related graph-structure evaluation, different objective | Yes |
| Defensive intervention safety and abstention | Not established in this comparison | Not established in this comparison | Not established in this comparison | — | Yes |
| PPO-based adaptive cyber-deception | Not established in this comparison | Not established in this comparison | Not established in this comparison | — | Yes |

*Note: This table summarises the capabilities evidenced in the specific studies and results compared here. “Not established in this comparison” does not mean that a research project could never support that capability. The table compares research scope, not overall performance; the methods use different datasets, tasks and evaluation protocols.*
