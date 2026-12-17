# MIRAGE methodology

## 1. Research objective

MIRAGE investigates provenance-based threat attribution and experimental defensive decision-making. System activity is represented as a directed graph of entities and events. The principal empirical dataset is DARPA Transparent Computing THEIA Engagement 3, accessed through PIDSMaker's preprocessed dataset release.

The current work is offline. It analyses historical event records and does not connect to a live Linux host.

## 2. Provenance representation

The observed entity classes are:

- **Subject/process:** a running program or process.
- **File:** a file that is accessed, created, or modified.
- **Netflow:** a network-flow object.

Events are converted into directed relationships using the dataset's source and destination index fields. The data schema used by the extraction includes event identifiers, operation names, timestamps, source/destination index IDs, and source/destination node types.

The graph is a forensic representation of recorded activity. It should not be interpreted as a complete record of every real-world action: missing sensors, data extraction choices, and dataset semantics affect the graph.

## 3. P1 — Cross-campaign attribution

A Random Forest classifier was trained and evaluated in two directions:

1. Train using Browser Extension campaign information and evaluate Firefox Backdoor.
2. Train using Firefox Backdoor campaign information and evaluate Browser Extension.

The baseline used engineered aggregate node/provenance features. A second feature configuration added graph-context information.

Evaluation metrics:

- Average Precision (AP)
- ROC-AUC
- F1-score
- Balanced accuracy
- Precision@1%
- Recall@1%
- Precision@5%
- Recall@5%
- Benign process false positive rate

The key result is mixed: aggregate features have better average AP and F1, while graph-context features have better average ROC-AUC, Recall@5%, and benign process FPR. Graph context did not improve AP.

## 4. Missing telemetry

The extraction tested random event deletion at 0%, 15%, 30%, 50%, and 70%.

This is a simple missing-at-random-like stress test. It is not equivalent to:

- sensor outages affecting continuous periods;
- loss concentrated in particular event types;
- host-specific telemetry loss;
- event suppression by an attacker; or
- logging pipeline backpressure.

The original run had one baseline run and three repetitions for non-zero loss settings per fold. Report uncertainty and repeat with more seeds before making robustness claims.

## 5. P2 — Resource-mediated path analysis

P2 investigates relationships between processes via intermediate resources. The path construction considers:

- process cloning events;
- file write followed by later read/open/execute-related activity;
- network send/connect relationships linked through netflow objects to later receive activity.

Source candidates were selected at K=10, 25, and 50. Labelled-source precision is the fraction of selected source nodes found in the available ground-truth labels.

This is not a path-level precision or recall metric. The project did not have a complete ground-truth set of causal edges for this evaluation. Unlabelled sources and candidates must not automatically be interpreted as benign.

## 6. V4 — Static counterfactual graph removal

For each candidate node, the experiment removes that node from a static directed graph and tests whether selected source-to-target pairs remain reachable.

Disconnection rate:

`disconnection_rate = disconnected_pairs / evaluated_pairs`

This measures graph connectivity under a static removal assumption. It does not establish that a real process termination would prevent the attack. Current limitations include sampled pair sets for large candidates and the absence of timestamp-respecting alternative-path search.

## 7. P3 — Intervention safety

Three configurations were compared:

- no supervisor;
- a heuristic gate;
- a strict safety supervisor.

Reported quantities include known malicious-process capture, benign false-action rate, and abstention rate.

The strict gate's near-total abstention is a failure mode, not evidence of a useful safe controller. Future work should calibrate risk and coverage on a validation set, predefine acceptable benign-risk limits, and evaluate the resulting operating point on untouched test data.

## 8. Separate PPO cyber-deception simulator

The synthetic simulator uses Gymnasium and Stable-Baselines3 PPO. It represents an artificial environment with attacker scenarios and defensive policy choices.

The recorded v2 run used 131,072 training timesteps, eight parallel environments, and a 45-step episode horizon. Its evaluation covers five policy configurations and five scenarios with 20 episodes per combination.

The reported PPO result includes 2.5% compromise, 72.5% containment, 25% attacker survival, and 100% benign false termination. This is simulated evidence only. It must not be combined with THEIA_E3 metrics into a single detection score.

## 9. Interpretation principles

- A high ROC-AUC does not guarantee useful precision at the analyst's review budget.
- A high-degree node is not automatically malicious.
- A ground-truth-unlabelled node is not automatically benign.
- Static disconnection is not measured attack prevention.
- A zero false-action rate with almost total abstention is not an effective safety system.
- Synthetic PPO results do not establish performance on a real operating system.
