# MIRAGE methodology

## 1. Project identity

MIRAGE is one research prototype with several connected experimental components. The empirical provenance track uses historical operating-system audit/provenance records from PIDSMaker THEIA_E3. The separate PPO track evaluates a learning policy in a synthetic, in-memory cyber-deception simulator.

The components are grouped below because they belong to the same prototype. Their scores measure different tasks and are not combined into one score.

## 2. Real-data provenance track: THEIA_E3

### 2.1 Provenance graph

Events are represented as directed relationships between system entities. The main entity classes are:

- **subject:** a process;
- **file:** a file object;
- **netflow:** a network-flow object.

Event source and destination identifiers must be mapped consistently to graph node identifiers. In the pipeline, `src_index_id` and `dst_index_id` are the graph endpoint identifiers; node metadata and ground-truth UUIDs must be joined through their corresponding index-ID mapping.

### 2.2 P1 — cross-campaign process attribution

P1 evaluates cross-campaign node attribution in two directions:

1. Train on the Browser Extension campaign and test on Firefox Backdoor.
2. Train on Firefox Backdoor and test on Browser Extension.

The baseline uses engineered aggregate process/provenance features with a Random Forest classifier. The comparison adds engineered graph-context features to the Random Forest. This is **not** a graph neural network; the graph context is encoded as features.

Reported metrics include Average Precision, ROC-AUC, F1, balanced accuracy, Precision@1%, Recall@1%, Precision@5%, Recall@5%, and a separately measured benign-process false-positive rate.

### 2.3 Missing-telemetry stress test

Recorded events are randomly deleted at 0%, 15%, 30%, 50% and 70% missingness, after which the attribution evaluation is repeated. The 0% baseline was run once; non-zero missingness settings were repeated three times per fold in the saved protocol.

This is an event-deletion stress test. It does not model realistic correlated outages, event-type-specific sensor loss, temporal outages, or an adaptive attacker suppressing selected telemetry.

### 2.4 P2 — resource-mediated process paths

P2 investigates observed process-to-process relationships through:

1. direct process clone relationships (`EVENT_CLONE`);
2. network-flow handoffs, where one process sends/connects to a flow and another receives from the same flow;
3. file handoffs, where one process writes a file and another later reads, opens, or executes it.

Candidate sources are selected by model score. The selected source budget is K=10, 25 or 50. Ground truth is used for post-selection auditing, not as the selection signal.

The reported statistic is **labelled-source precision**: the fraction of selected source nodes found in the available node-level ground truth. It is not path-level precision, edge-level causal accuracy, or proof that every path is malicious. Unlabelled candidate nodes are not automatically benign.

### 2.5 V4 — counterfactual graph analysis

V4 copies the observed directed provenance graph, removes a candidate node, and compares sampled source-to-target reachability before and after removal.

`structural disruption rate = disconnected previously-reachable pairs / previously-reachable pairs`

Some candidate assessments use 300 sampled pairs. The analysis is static and direction-aware but does not enforce timestamp ordering when looking for alternative paths. A disconnected pair is a graph-structure observation, not evidence of real attack prevention, process termination, or successful containment.

### 2.6 P3 — intervention safety gate

P3 compares three deterministic decision policies:

- no safety supervisor;
- a simple heuristic gate;
- a strict separate safety supervisor.

It reports benign false-action rate, known malicious-process capture and abstention. The results expose a risk/coverage trade-off: the strict gate reaches zero observed benign false actions in the clean summary, but captures very few known malicious processes and abstains on nearly all candidates. It should be interpreted as an overly conservative gate, not a successful safety solution.

## 3. Synthetic PPO cyber-deception track

The separate PPO experiment uses Gymnasium and Stable-Baselines3. The environment simulates attacker state and defensive actions in in-memory Python objects. Its action space includes monitoring, serving a decoy/honeyfile, throttling simulated attacker progress, and simulated process containment.

The recorded PPO v2 run used 131,072 timesteps, eight parallel environments, a 45-step episode horizon, five policies, five scenarios and 20 evaluation episodes per policy/scenario (500 policy-scenario evaluations).

This simulator does not read or modify the Colab host, real files, real processes, credentials, network sockets, or kernel interfaces. Synthetic results do not demonstrate real endpoint-defence effectiveness.

The separately included earlier PPO reference notebook/script uses 30,000 timesteps, one vectorized environment, a 40-step horizon and five narrated evaluation episodes. It is not the exact source code for the PPO v2 results.

## 4. Interpretation rule

MIRAGE's reported metrics answer distinct questions:

- P1 measures node-attribution ranking on sampled campaign graphs.
- Missing-telemetry results measure sensitivity to random event deletion.
- P2 measures ground-truth overlap of selected source nodes and reports path-record counts.
- V4 measures static graph reachability changes after candidate removal.
- P3 measures capture, false-action and abstention trade-offs.
- PPO measures policy outcomes in a synthetic environment.

They must remain in separate result subsections and must not be collapsed into an overall accuracy or compared directly as if they shared a common test population.
