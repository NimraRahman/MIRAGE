# Literature comparison and references

I use this section to place MIRAGE in the context of recent provenance-based intrusion detection and attack-investigation research. My comparison is methodological; I am not claiming that MIRAGE outperforms the published systems.

## ORTHRUS — node-level attribution and quality of attribution

**Jiang et al., “ORTHRUS: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems,” 34th USENIX Security Symposium, 2025.**

ORTHRUS combines a spatio-temporal graph neural network encoder with dependency-based attack-path reconstruction. Its motivation is quality of attribution: a detection output should reduce analyst investigation effort, rather than simply produce a high volume of alerts.

The published comparison I refer to records ORTHRUS-full at TP=48, FP=11, TN=699,166, FN=70, precision 0.81 and MCC 0.57. The anomaly-only variant is recorded at TP=8, FP=0, TN=699,177, FN=110, precision 1.00 and MCC 0.26.

**How I relate it to MIRAGE:** ORTHRUS is my closest comparator for P1's node-level attribution. However, I report Average Precision on sampled attack-window nodes and calculate benign-process FPR separately. ORTHRUS reports thresholded confusion counts on its own evaluation population. I therefore do not compare these numbers directly.

Source: https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang

## MotifTrace — temporal motifs and multi-stage path reconstruction

**Chen et al., “MotifTrace: multi-stage attack investigation via automated stage discovery and path reconstruction on provenance graphs,” Cybersecurity 9, article 241, 2026.**

MotifTrace uses MotifEmbed to learn edge-level representations of temporal subgraph patterns, discovers behavioural attack stages, and applies PathRank to rank paths within stages and merge them across stages. The paper reports an average multi-stage Macro-F1 of 0.88 across six campaigns. Its single-stage Micro-F1 results include 0.93 for Browser Extension, 0.90 for Firefox Backdoor and 0.91 for Pine Backdoor.

**How I relate it to MIRAGE:** I consider MotifTrace relevant to P2 and V4 because it studies temporal causal paths. Its task is edge-level investigation and multi-stage reconstruction, whereas my P1 scores process nodes and my P2 reports source-node ground-truth overlap plus observed path records. I have not implemented MotifEmbed or PathRank in MIRAGE.

Source: https://doi.org/10.1186/s42400-026-00651-x

## PIDSMaker — standardised evaluation framework and leaderboard

**Bilot, Jiang and Pasquier, “PIDSMaker: Building and Evaluating Provenance-based Intrusion Detection Systems,” 2026.**

PIDSMaker provides a standardised framework for developing and evaluating provenance-based IDSs. It addresses inconsistent preprocessing, data splits, ground-truth labels, metrics and tuning procedures. The current leaderboard v1 covers nine datasets and tuned provenance/network IDS configurations. The project summary records mean ADP values of 0.713 for Velox + SPIDER, 0.700 for ORTHRUS, and 0.614 for Velox.

The leaderboard documentation states that its tuned configurations select hyperparameters using test-set labels. I therefore interpret those values as an optimistic tuned benchmark rather than a label-free generalisation estimate.

**How I relate it to MIRAGE:** I use PIDSMaker as an important reference for reproducing and aligning the THEIA_E3 protocol. My current benign sample dates differ from the published ORTHRUS training window, so I do not claim that my metrics directly reproduce the PIDSMaker leaderboard.

Sources:
- Paper: https://arxiv.org/abs/2601.22983
- Leaderboard methodology: https://ubc-provenance.github.io/PIDSMaker/guide/leaderboard/
- Dataset catalogue: https://huggingface.co/datasets/pidsmaker/datasets

## SDTED — causality-preserving graph evaluation

**Suarez-Roman and Tapiador, “Attack structure matters: Causality-preserving metrics for Provenance-based Intrusion Detection Systems,” Computers & Security 157, 104578, 2025.**

SDTED (Structure and Depth Preserving Tree Edit Distance) is a graph-structure similarity measure designed to reflect causal structure and depth in provenance graphs. It addresses evaluation of reconstructed attack graphs, for which node-level precision and recall may be inadequate.

**How I relate it to MIRAGE:** I include SDTED as a methodological comparator for future evaluation of P2/V4 graph reconstruction and counterfactual structure. It is not a detector with a directly comparable P1 AP/F1 score.

Source: https://doi.org/10.1016/j.cose.2025.104578

## My current research position

The evidence I have recorded supports MIRAGE as an exploratory prototype with cross-campaign node ranking, resource-mediated path analysis, static graph counterfactuals, safety-gate experiments and a separate synthetic PPO test. It does not establish state-of-the-art superiority or a novel causal-path reconstruction algorithm. My strongest next evaluation steps are protocol alignment with PIDSMaker, repeated and confidence-interval-backed telemetry experiments, time-respecting path analysis and a safety supervisor evaluated with a calibrated risk-coverage curve.
