# Limitations and future work

## Current limitations

### 1. Dataset and split limitations

The current extraction reported zero events for 2, 6, 7, and 8 April, although the published ORTHRUS protocol lists 2–8 April as its training period. Benign validation and test data were sampled. The current experiment must not be described as an exact reproduction of the published benchmark.

### 2. Dataset scope

The main empirical pipeline uses one historical Linux provenance dataset and two attack campaigns. Generalisation to other systems, operating-system versions, hosts, and attack families has not been demonstrated.

### 3. Ground-truth incompleteness

The pipeline uses ORTHRUS labels. Unlabelled nodes are not necessarily benign. Alternative label sources, including REAPR and ThreaTrace where available, may produce materially different evaluation results.

### 4. Attribution quality

The aggregate Random Forest has mean AP 0.5047 and ROC-AUC 0.9402, but mean Precision@5% is only 0.0405. High ranking separation does not guarantee a useful analyst alert list.

### 5. Missing telemetry realism

The missing-event experiment uses random deletion and limited repetitions. Real sensor failure may be correlated by event type, host, time interval, or process. Adversarial suppression is also not represented.

### 6. Path evaluation

P2 reports source-label precision for selected source nodes. It does not yet have complete ground-truth causal-edge labels to establish path-level precision and recall. High fan-out nodes and large path counts need forensic validation.

### 7. Counterfactual limitations

V4 is static, not time-respecting. It does not search for alternatives under nondecreasing timestamps. Two large candidate pair sets were sampled rather than fully enumerated. Graph disconnection is not equivalent to actual attack prevention.

### 8. Benign impact

The current same-executable and degree-distribution checks are proxies. The experiment has not directly measured legitimate workload dependency loss or collateral damage caused by a proposed action.

### 9. Intervention safety

The strict P3 gate abstains on 97.76% of clean-telemetry cases and captures only 1.06% of known malicious processes. It is not a usable safety supervisor in its current form.

### 10. Synthetic PPO limitations

PPO operates in an artificial environment. The reported 100% benign false-termination result is a serious safety failure. These results do not demonstrate that the agent can safely defend a real host.

### 11. Deployment limitations

No validated live eBPF collector, real-time graph pipeline, production decision service, or safe process-containment mechanism is included in the current research results.

## Recommended future experiments

1. Reconcile data extraction dates, sampling, ground truth, and entity granularity with the published benchmark setup.
2. Run label-sensitivity experiments using ORTHRUS, REAPR, and ThreaTrace labels where supported.
3. Benchmark against available PIDSMaker systems on the same split, label source, test population, and evaluation metrics.
4. Repeat missing-telemetry tests with at least 10 seeds and correlated/type-selective failure scenarios.
5. Use all source-target pairs where feasible and enforce timestamp-respecting paths in counterfactual analysis.
6. Quantify benign dependency impact using held-out benign workloads, rather than only graph degree proxies.
7. Redesign P3 around validation-calibrated risk–coverage curves and a predeclared benign false-action constraint.
8. Keep PPO separate until the defensive safety layer has credible evidence of usefulness.
9. Evaluate additional provenance datasets and environments before claiming generalisation.

## Potential future research framing

**Uncertainty-Aware, Benign-Dependency-Constrained Counterfactual Intervention for Provenance-Based Intrusion Response**

A possible objective is to balance:

- disruption of time-respecting attack paths;
- impact on legitimate application and process dependencies; and
- uncertainty in the available telemetry and attribution.

This is a proposed research direction. A literature review and new experiments are required before claiming novelty or superiority.
