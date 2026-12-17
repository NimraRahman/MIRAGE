# MIRAGE methodology

## 1. How I organised the project

I developed MIRAGE as one research prototype with several connected experimental components. The empirical provenance track uses historical operating-system audit/provenance records from PIDSMaker THEIA_E3. I kept the PPO track separate because it evaluates a learning policy in a synthetic, in-memory cyber-deception simulator.

I group the components under one project, but I keep their scores separate because they measure different tasks.

## 2. Real-data provenance track: THEIA_E3

### 2.1 Provenance graph

I represent events as directed relationships between system entities. The main entity classes are:

- **subject:** a process;
- **file:** a file object;
- **netflow:** a network-flow object.

In my pipeline, `src_index_id` and `dst_index_id` are the graph endpoint identifiers. I map node metadata and ground-truth UUIDs through their corresponding index-ID mapping so that the labels refer to the correct graph nodes.

### 2.2 P1 — Cross-campaign process attribution

I evaluate P1 in two directions:

1. Train on Browser Extension and test on Firefox Backdoor.
2. Train on Firefox Backdoor and test on Browser Extension.

For the baseline, I use engineered aggregate process/provenance features with a Random Forest classifier. I compare it with a Random Forest that also receives engineered graph-context features. This is **not** a graph neural network; I encode graph context as features.

I report Average Precision, ROC-AUC, F1, balanced accuracy, Precision@1%, Recall@1%, Precision@5%, Recall@5%, and a separately measured benign-process false-positive rate.

### 2.3 Missing-telemetry stress test

I randomly delete recorded events at 0%, 15%, 30%, 50% and 70% missingness, then repeat the attribution evaluation. In the saved protocol, I ran the 0% baseline once and repeated non-zero missingness settings three times per fold.

This is an event-deletion stress test. It does not model realistic correlated outages, event-type-specific sensor loss, temporal outages, or an adaptive attacker suppressing selected telemetry.

### 2.4 P2 — Resource-mediated process paths

I investigate observed process-to-process relationships through:

1. direct process clone relationships (`EVENT_CLONE`);
2. network-flow handoffs, where one process sends/connects to a flow and another receives from the same flow;
3. file handoffs, where one process writes a file and another later reads, opens, or executes it.

I select candidate sources by model score and use a source budget of K=10, 25 or 50. I use ground truth for post-selection auditing, not as the selection signal.

I report **labelled-source precision**: the fraction of selected source nodes found in the available node-level ground truth. This is not path-level precision, edge-level causal accuracy, or proof that every path is malicious. I do not automatically treat unlabelled candidate nodes as benign.

### 2.5 V4 — Counterfactual graph analysis

For V4, I copy the observed directed provenance graph, remove a candidate node, and compare sampled source-to-target reachability before and after removal.

`structural disruption rate = disconnected previously-reachable pairs / previously-reachable pairs`

For some candidate assessments, I use 300 sampled pairs. My analysis is static and direction-aware, but it does not enforce timestamp ordering when it looks for alternative paths. A disconnected pair is a graph-structure observation, not evidence of real attack prevention, process termination, or successful containment.

### 2.6 P3 — Intervention safety gate

I compare three deterministic decision policies:

- no safety supervisor;
- a simple heuristic gate;
- a strict separate safety supervisor.

I report benign false-action rate, known malicious-process capture and abstention. The results show a risk/coverage trade-off: the strict gate reaches zero observed benign false actions in the clean summary, but captures very few known malicious processes and abstains on nearly all candidates. I interpret this as an overly conservative gate, not a successful safety solution.

## 3. Synthetic PPO cyber-deception track

I use Gymnasium and Stable-Baselines3 for the separate PPO experiment. The environment simulates attacker state and defensive actions in in-memory Python objects. Its action space includes monitoring, serving a decoy/honeyfile, throttling simulated attacker progress, and simulated process containment.

My recorded PPO v2 run used 131,072 timesteps, eight parallel environments, a 45-step episode horizon, five policies, five scenarios and 20 evaluation episodes per policy/scenario (500 policy-scenario evaluations).

The simulator does not read or modify the Colab host, real files, real processes, credentials, network sockets, or kernel interfaces. I therefore do not treat synthetic results as evidence of real endpoint-defence effectiveness.

The separately included earlier PPO reference notebook/script uses 30,000 timesteps, one vectorized environment, a 40-step horizon and five narrated evaluation episodes. It is not the exact source code for my PPO v2 results.

## 4. How I interpret the results

I use the reported metrics to answer distinct questions:

- P1 measures node-attribution ranking on sampled campaign graphs.
- Missing-telemetry results measure sensitivity to random event deletion.
- P2 measures ground-truth overlap of selected source nodes and reports path-record counts.
- V4 measures static graph-reachability changes after candidate removal.
- P3 measures capture, false-action and abstention trade-offs.
- PPO measures policy outcomes in a synthetic environment.

I keep these results in separate subsections. I do not collapse them into an overall accuracy or compare them directly as if they shared a common test population.
