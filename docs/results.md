# MIRAGE results

## Interpretation

MIRAGE is one prototype, but the experiments target different outcomes. No overall MIRAGE accuracy or combined score is computed. The result tables in `results/tables/` preserve the individual metrics.

## P1 — cross-campaign attribution

The empirical evaluation uses two directions: Browser Extension → Firefox Backdoor and Firefox Backdoor → Browser Extension.

| Training → test | Model | AP | ROC-AUC | F1 | Balanced accuracy | Precision@1% | Recall@1% | Precision@5% | Recall@5% | Benign-process FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Browser → Firefox | Aggregate RF | 0.5599 | 0.9407 | 0.0618 | 0.7908 | 0.2538 | 0.5690 | 0.0526 | 0.5862 | 0.0000 |
| Browser → Firefox | Graph-context RF | 0.4326 | 0.9393 | 0.0631 | 0.7845 | 0.2308 | 0.5172 | 0.0511 | 0.5690 | 0.0000 |
| Firefox → Browser | Aggregate RF | 0.4496 | 0.9397 | 0.1838 | 0.8473 | 0.1161 | 0.6721 | 0.0283 | 0.8197 | 0.0052 |
| Firefox → Browser | Graph-context RF | 0.3316 | 0.9818 | 0.1673 | 0.8547 | 0.1190 | 0.6885 | 0.0306 | 0.8852 | 0.0016 |

Mean values:

| Metric | Aggregate RF | Graph-context RF |
|---|---:|---:|
| AP | **0.5047** | 0.3821 |
| ROC-AUC | 0.9402 | **0.9606** |
| F1 | **0.1228** | 0.1152 |
| Balanced accuracy | 0.8191 | 0.8196 |
| Precision@5% | 0.0405 | 0.0408 |
| Recall@5% | 0.7029 | **0.7271** |
| Benign-process FPR | 0.002578 | **0.000825** |

The Random Forest models use engineered features. The graph-context model adds engineered graph context; it is not a GNN. Graph context raises mean ROC-AUC and Recall@5% slightly, but reduces mean AP and F1. Precision among the top 5% of nodes remains low.

## Missing-telemetry stress test

| Events missing | Aggregate RF AP | Graph-context RF AP |
|---:|---:|---:|
| 0% | 0.5047 | 0.3821 |
| 15% | 0.3234 | 0.2259 |
| 30% | 0.1805 | 0.1096 |
| 50% | 0.0897 | 0.0656 |
| 70% | 0.0402 | 0.0364 |

This is random event deletion. It is not a simulation of realistic correlated, type-dependent, temporal or adversarial telemetry loss. The 0% baseline was run once; non-zero rates were repeated three times per fold.

## P2 — resource-mediated path investigation

P2 builds process-to-process path records through process clone, file handoff and network-flow handoff relationships. Source nodes are selected by model score, then audited against available node-level labels.

| Fold | Training → test | Labelled-source precision K=10 | K=25 | K=50 | Deduplicated path records |
|---|---|---:|---:|---:|---:|
| 1 | Browser Extension → Firefox Backdoor | 1.00 | 0.76 | 0.48 | 716 |
| 2 | Firefox Backdoor → Browser Extension | 0.00 | 0.32 | 0.64 | 25,329 |

Labelled-source precision is the overlap of selected source nodes with the supplied ground truth. It is not path-level precision, edge-level recall, or proof that every generated path is malicious. Candidate absence from the label set does not prove benign behaviour.

## V4 — counterfactual graph reachability

| Candidate | Previously reachable sampled pairs | Disconnected after node removal | Structural disruption |
|---|---:|---:|---:|
| 284406 | 300 | 298 | 99.33% |
| 216933 | 300 | 300 | 100% |

V4 removes a candidate node from a copy of the directed graph and measures sampled source-target reachability. The procedure is static and does not enforce timestamp-ordered alternative routes. Graph disconnection is not real process termination, containment, or evidence of avoided malicious activity.

## P3 — safety gate

| Policy | Known malicious-process capture | Benign false-action rate | Abstention |
|---|---:|---:|---:|
| No supervisor | 76.01% | 0.0825% | 0% |
| Heuristic gate | 66.74% | 0.0515% | 0% |
| Strict supervisor | 1.06% | 0% | 97.76% |

The strict gate's zero observed benign false-action rate comes with very low capture and near-universal abstention. The result reveals an overly conservative decision rule, not a solved intervention-safety problem.

## PPO v2 — synthetic simulator

The saved experiment used 131,072 training timesteps, eight parallel environments, 45-step episodes, five policies, five scenarios and 20 evaluation episodes per policy/scenario (500 policy/scenario evaluations).

| Policy | Attacker compromise | Attacker containment | Survival to horizon | Benign intervention per step | Benign false termination |
|---|---:|---:|---:|---:|---:|
| No defense | 100% | 0% | 0% | 0% | 0% |
| Random | 2.5% | 97.5% | 0% | 65.4% | 100% |
| Static deception | 100% | 0% | 0% | 63.0% | 0% |
| Rule-based | 0% | 100% | 0% | 54.5% | 100% |
| MIRAGE PPO | 2.5% | 72.5% | 25% | 16.6% | 100% |

For MIRAGE PPO, mean final attacker progress was 84.3%. The 100% benign false-termination rate is a severe safety failure in the synthetic test. The evaluation does not support a claim of live operating-system protection.

## Limits on comparison

The P1 metrics, P2 source overlap, V4 reachability, P3 safety rates, and synthetic PPO outcomes describe different tasks and denominators. Published work also uses different splits, labels, populations and metric definitions. The values are not a common leaderboard and should not be combined into one score.
