# MIRAGE
### Provenance-Guided Threat Attribution and Experimental Cyber Defence

MIRAGE is an **exploratory cybersecurity research prototype** that studies how operating-system activity records can be used to investigate cyberattacks and evaluate possible defensive actions.

In simple terms, Linux records interactions between processes, files, and network activity. MIRAGE represents those interactions as a provenance graph and explores whether machine learning and graph analysis can help answer four questions:

1. Can a model trained using one attack campaign identify suspicious processes in another campaign?
2. Can process, file, and network relationships help investigators explore possible attack paths?
3. What source-to-target relationships in an offline graph become disconnected when a candidate node is removed?
4. Can an intervention gate reduce inappropriate defensive actions without abstaining on almost every case?

The repository also documents a **separate synthetic PPO cyber-deception simulator**. The simulator is not trained on the THEIA_E3 dataset and is not evidence of live-system performance.

> **Research status:** Preliminary offline research prototype. MIRAGE is not a production intrusion-detection system, does not perform live process containment, and has not been validated for automated response on real hosts. Results below are exploratory and have important protocol and evaluation limitations.

## Repository status

The original public repository initially contained only its README and MIT licence. This preparation branch now adds the recovered THEIA_E3 notebook and Python script, the earlier PPO reference notebook and script, recorded P1/PPO CSVs, the preserved PPO v2 run log, summary tables, and research documentation. The exact PPO v2 source that generated the 500-episode results and the original full P2/V4/P3 raw outputs and plots were not recovered. See [Code and reproducibility status](docs/code-and-reproducibility-status.md).

## Project at a glance

| Item | Description |
|---|---|
| Project | MIRAGE |
| Research area | Provenance-based cybersecurity, threat attribution, attack investigation, experimental defensive decision-making |
| Main empirical dataset | PIDSMaker-preprocessed DARPA Transparent Computing THEIA_E3 |
| Operating-system context | Linux provenance records |
| Main entity types | Processes/subjects, files, network-flow objects |
| Main classifier | Random Forest with engineered provenance features |
| Graph analysis | Directed process/file/network relationships; resource-mediated path analysis; static node-removal analysis |
| Separate simulator | Gymnasium environment with Stable-Baselines3 PPO |
| Evaluation style | Cross-campaign offline evaluation and synthetic simulation |
| Current status | Exploratory research prototype; not live or production-ready |

## Start here: code and notebooks

The main Colab notebook and source are available in this branch:

- [Main THEIA_E3 notebook](notebooks/MIRAGE_THEIA_E3_Complete_Pipeline.ipynb) — P1, missing telemetry, resource-mediated P2, V4, and P3.
- [THEIA_E3 Python script](scripts/theia_e3_pipeline.py) — Python export of the main pipeline.
- [Earlier PPO notebook](notebooks/MIRAGE_PPO_Simulator_Earlier_Reference.ipynb) — synthetic PPO reference implementation.
- [Earlier PPO Python script](scripts/ppo_simulator_earlier_reference.py) — Python export of that earlier notebook.
- [Dependency lists](requirements/) — separate package lists for the empirical pipeline and PPO reference.

The THEIA_E3 notebook is designed for Google Colab and downloads the pinned dataset snapshot. Read [dataset and protocol notes](docs/dataset-and-protocol.md) before running it. The recovered earlier PPO notebook does **not** reproduce the later PPO v2 policy-comparison results; the exact PPO v2 generating source remains missing.

## Research design

The project contains one research prototype with several connected experiments. These are experimental components of MIRAGE, not separate products.

### Main empirical track: THEIA_E3 provenance analysis

| Experiment | Purpose | Main methods |
|---|---|---|
| P1 — Cross-campaign attribution | Test transfer between two attack campaigns | Engineered features, Random Forest, aggregate-versus-graph-context comparison |
| Missing-telemetry evaluation | Measure sensitivity to randomly removed events | 0%, 15%, 30%, 50%, and 70% event deletion |
| P2 — Resource-mediated path analysis | Explore paths connecting processes through files and network activity | Process-clone edges, file handoffs, network-flow handoffs, source/candidate/target analysis |
| V4 — Counterfactual graph analysis | Estimate which recorded source-to-target pairs become disconnected after candidate-node removal | Static directed graph reachability and candidate removal |
| P3 — Intervention safety evaluation | Compare defensive decision gates | No supervisor, heuristic gate, strict supervisor; capture, false-action, and abstention measurements |

### Separate synthetic track: PPO cyber-deception

The PPO simulator uses Gymnasium and Stable-Baselines3 Proximal Policy Optimization (PPO) to learn a policy in an artificial cybersecurity environment. It is separate from the THEIA_E3 empirical pipeline. It does not establish effectiveness on real operating-system telemetry.

## Dataset

The main empirical experiments use the **THEIA_E3** dataset distributed through the PIDSMaker project. The published PIDSMaker documentation describes the full preprocessed THEIA_E3 dataset as approximately 1.26 million nodes and 44.4 million events. The data contain subject/process, file, and netflow entities.

Two attack campaigns were evaluated:

- **Browser Extension** — the attack campaign associated with the THEIA E3 browser-extension scenario.
- **Firefox Backdoor** — the Firefox backdoor campaign.

The experiment used the ORTHRUS ground-truth mapping available in the pipeline. The run record states that 61 Browser Extension and 58 Firefox Backdoor UUIDs were mapped to index IDs, with no unmapped IDs. UUID/index-ID counts and process-level counts are different units and should not be conflated.

### Sampling used in the current run

| Partition | Date | Events processed |
|---|---|---:|
| Benign training | 3 April 2018 | 80,000 |
| Benign training | 4 April 2018 | 80,000 |
| Benign training | 5 April 2018 | 80,000 |
| Benign validation | 9 April 2018 | 120,000 sampled |
| Benign test | 13 April 2018 | 120,000 sampled |
| Browser Extension | 12 April 2018 | 259,680 |
| Firefox Backdoor | 10 April 2018 | 223,029 |

**Protocol caveat:** the extraction returned zero events for 2, 6, 7, and 8 April. ORTHRUS reports a training window of 2–8 April, validation on 9 April, and testing on 10, 12, and 13 April. Therefore, the MIRAGE run documented here is not an exact reproduction of that published split. See [Dataset and protocol notes](docs/dataset-and-protocol.md).

## Main empirical results

### P1 — Cross-campaign attribution

The model was trained and tested in two directions: Browser Extension to Firefox Backdoor, and Firefox Backdoor to Browser Extension.

| Mean metric across folds | Aggregate-feature RF | Graph-context RF |
|---|---:|---:|
| Average Precision (AP) | **0.5047** | 0.3821 |
| ROC-AUC | 0.9402 | **0.9606** |
| F1-score | **0.1228** | 0.1152 |
| Balanced accuracy | 0.8191 | 0.8196 |
| Precision@5% | 0.0405 | 0.0408 |
| Recall@5% | 0.7029 | **0.7271** |
| Benign process FPR | 0.002577 | **0.000825** |

The aggregate-feature model has higher mean AP and F1, while graph-context features have higher mean ROC-AUC and Recall@5%, and lower benign process FPR. The graph-context feature set did not improve mean AP.

**Interpretation:** high ROC-AUC does not automatically mean that the top-ranked alerts are useful. Precision@5% is low, so the current ranking still requires substantial improvement before it could support analyst-ready attribution.

### Missing-telemetry experiment

| Events randomly removed | Aggregate-feature AP | Graph-context AP |
|---:|---:|---:|
| 0% | 0.5047 | 0.3821 |
| 15% | 0.3234 | 0.2259 |
| 30% | 0.1805 | 0.1096 |
| 50% | 0.0897 | 0.0656 |
| 70% | 0.0402 | 0.0364 |

Performance deteriorated substantially as randomly selected events were removed. This is a random-deletion stress test; it does not yet represent realistic correlated sensor outages or adversarial telemetry suppression.

### P2 — Resource-mediated path analysis

P2 explored process-to-process relationships through process-clone events, file handoffs, and network-flow handoffs. Labelled-source precision was measured at source budgets K=10, 25, and 50.

| Training campaign → evaluation campaign | K=10 | K=25 | K=50 |
|---|---:|---:|---:|
| Browser Extension → Firefox Backdoor | 1.00 | 0.76 | 0.48 |
| Firefox Backdoor → Browser Extension | 0.00 | 0.32 | 0.64 |

These figures measure whether selected source nodes overlap the available ground-truth labels. They are **not** edge-level path precision, path recall, or a complete attack-path reconstruction F1-score.

The experiment also surfaced candidate processes for further forensic inspection, including a process associated with `/var/log/mail`. High fan-out or high path counts alone do not prove maliciousness.

### V4 — Static counterfactual graph analysis

| Candidate | Pairs evaluated | Pairs disconnected | Static disconnection |
|---|---:|---:|---:|
| 284406 | 300 sampled of 646 | 298 | 99.33% |
| 284529 | 1 | 0 | 0% |
| 284578 | 68 | 68 | 100% |
| 216374 | 2 | 1 | 50% |
| 216473 | 3 | 0 | 0% |
| 216760 | 8 | 4 | 50% |
| 216784 | 10 | 5 | 50% |
| 216834 | 12 | 6 | 50% |
| 216932 | 6 | 0 | 0% |
| 216933 | 300 sampled of 25,287 | 300 | 100% |

This is a static graph-removal experiment. It does not yet enforce time-respecting alternative paths, and sampled pairs were used for the two largest candidate pair sets. Disconnection in a recorded graph is not proof that a real attack would be prevented by terminating a process.

### P3 — Intervention safety evaluation

| Policy | Known malicious-process capture | Benign false-action rate | Abstention |
|---|---:|---:|---:|
| No supervisor | 76.01% | 0.0825% | 0% |
| Heuristic gate | 66.74% | 0.0515% | 0% |
| Strict supervisor | 1.06% | 0% | 97.76% |

The strict supervisor avoided observed benign false actions in this evaluation, but it abstained on nearly all cases and captured very few known malicious processes. This is not a successful practical safety mechanism.

## Summary-derived figures

The following SVG charts were generated from the recorded experiment summary values. They are new visual summaries, **not** the original plots exported by the Colab runs:

- [P1 mean cross-campaign metrics](results/figures/p1_mean_metrics.svg)
- [P1 average precision under missing telemetry](results/figures/missing_telemetry_ap.svg)
- [P2 labelled-source precision by K](results/figures/p2_source_selection_precision.svg)
- [P3 intervention safety trade-off](results/figures/p3_safety_tradeoff.svg)
- [V4 static graph disconnection](results/figures/v4_static_disconnection.svg)

## Separate PPO cyber-deception simulation

The synthetic PPO experiment used Gymnasium and Stable-Baselines3. The recorded run used 131,072 training timesteps, eight parallel environments, and a 45-step episode horizon. The reported evaluation covered 500 episodes across five policy types and five simulated scenarios.

| MIRAGE PPO v2 reported result | Value |
|---|---:|
| Attack compromise | 2.5% |
| Containment | 72.5% |
| Attacker survival to horizon | 25.0% |
| Benign false termination | 100% |

The benign false-termination result is a serious safety failure. This experiment is an artificial simulator and must not be described as real-world containment evidence. The exact v2 source notebook/script must be included before claiming full reproducibility.

## Comparison with published research

| Research | Task / method | Reported results |
|---|---|---|
| **MIRAGE — this prototype** | Cross-campaign Random Forest attribution, resource-mediated provenance paths, static counterfactual graph analysis, safety gating, and a separate synthetic PPO simulator | P1 aggregate RF: AP 0.5047, ROC-AUC 0.9402, F1 0.1228, BA 0.8191, P@5% 0.0405, R@5% 0.7029. Graph-context RF: AP 0.3821, ROC-AUC 0.9606, F1 0.1152, BA 0.8196, P@5% 0.0408, R@5% 0.7271. P2 source precision: Fold 1 1.00/0.76/0.48 and Fold 2 0.00/0.32/0.64 for K=10/25/50. V4: 99.33% and 100% static disconnection on two sampled candidate pair sets. P3 strict gate: 1.06% malicious capture, 0% observed benign false actions, 97.76% abstention. PPO: 2.5% compromise, 72.5% containment, 25% attacker survival, 100% benign false termination. |
| **ORTHRUS (USENIX Security 2025)** | Spatio-temporal GNN and dependency-based attribution on provenance graphs | THEIA_E3 results reported for ORTHRUS-full: TP=48, FP=11, FN=70, precision=0.81, MCC=0.57. ORTHRUS-ano: TP=8, FP=0, FN=110, precision=1.00, MCC=0.26. |
| **MotifTrace (Cybersecurity, 2026)** | Temporal motif embeddings, automatic stage discovery, and causal path ranking | Single-stage Micro-F1: Browser Extension 0.93, Firefox Backdoor 0.90, Pine Backdoor 0.91. Average multi-stage Macro-F1 across six campaigns: 0.88. |
| **PIDSMaker (ACM KDD 2026)** | Standardised framework for constructing and benchmarking provenance IDSs | Framework paper rather than one detector result. Its December 2026 v6.0.0 project release reports 18 systems tuned across nine datasets. |
| **SDTED (Computers & Security, 2025)** | Causality-preserving graph-structure comparison | Introduces Structure and Depth Preserving Tree Edit Distance for comparing reconstructed provenance graphs; not a directly comparable intrusion detector score. |

**Comparison caution:** these results are not a common leaderboard. MIRAGE P1 uses its own sampled attack-window evaluation and reports benign process FPR separately. ORTHRUS uses a different evaluation protocol and reports thresholded confusion metrics. MotifTrace evaluates edge/path reconstruction, PIDSMaker is a benchmarking framework, and SDTED evaluates graph similarity. Their scores must not be ranked as if they measured the same task.

## Limitations

1. The dataset extraction and sampling protocol does not yet match the published ORTHRUS date split.
2. The evaluation uses one provenance dataset and two attack campaigns.
3. Ground-truth labels are incomplete; an unlabelled node must not automatically be treated as benign.
4. P1 has high ROC-AUC but low Precision@5%, limiting practical alert usefulness.
5. Missing-event tests use random deletion and have limited repetitions.
6. P2 source-label precision is not a full path-reconstruction evaluation.
7. V4 is static and does not yet test timestamp-respecting alternative paths.
8. V4 samples pairs for two large candidate sets.
9. Benign dependency impact is not directly measured.
10. P3 strict supervision achieves low false actions largely through near-total abstention.
11. PPO is synthetic and has a 100% benign false-termination result.
12. No live eBPF collection, host deployment, or real process containment has been implemented or validated.

See [Limitations and future work](docs/limitations-and-future-work.md).

## Recommended future work

- Reconcile the THEIA_E3 extraction with the published train/validation/test dates and save full run manifests.
- Evaluate alternative ground-truth sources, including ORTHRUS, REAPR, and ThreaTrace where supported.
- Benchmark using PIDSMaker with consistent data splits, labels, population, and metrics.
- Repeat missing-telemetry tests with more random seeds and realistic correlated/type-selective failure patterns.
- Implement all-pair, time-respecting counterfactual reachability.
- Measure benign workload dependency impact directly.
- Replace the rigid P3 gate with validation-calibrated risk–coverage evaluation.
- Revisit PPO only after a credible safety supervisor has been developed and tested.

A possible future framing is **uncertainty-aware, benign-dependency-constrained counterfactual intervention for provenance-based intrusion response**. This is a research direction, not a verified novelty claim.

## Reproducibility and data

- Dataset source and protocol notes: [docs/dataset-and-protocol.md](docs/dataset-and-protocol.md)
- Methods: [docs/methodology.md](docs/methodology.md)
- Results: [docs/results.md](docs/results.md)
- Literature: [docs/literature-comparison.md](docs/literature-comparison.md)
- Limitations: [docs/limitations-and-future-work.md](docs/limitations-and-future-work.md)
- Code status: [docs/code-and-reproducibility-status.md](docs/code-and-reproducibility-status.md)

The raw THEIA_E3 dataset is not included in this repository. Users should obtain it from the official project/dataset source and comply with the original dataset terms. Do not commit credentials, access tokens, private logs, or unrelated personal data.

## Key references

1. Jiang et al., [ORTHRUS: Achieving High Quality of Attribution in Provenance-based Intrusion Detection Systems](https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang), USENIX Security 2025.
2. Chen et al., [MotifTrace: multi-stage attack investigation via automated stage discovery and path reconstruction on provenance graphs](https://doi.org/10.1186/s42400-026-00651-x), *Cybersecurity*, 2026.
3. Bilot, Jiang and Pasquier, [PIDSMaker: Building and Evaluating Provenance-based Intrusion Detection Systems](https://doi.org/10.1145/3770855.3817514), ACM KDD 2026.
4. Suarez-Roman and Tapiador, [Attack structure matters: Causality-preserving metrics for Provenance-based Intrusion Detection Systems](https://doi.org/10.1016/j.cose.2025.104578), *Computers & Security*, 2025.
5. [PIDSMaker dataset and framework documentation](https://ubc-provenance.github.io/PIDSMaker/).

## Code and results availability

This branch currently documents the project and experimental results available in the research record. Original executable notebooks, exact run configurations, model artefacts, raw per-node predictions, and original plots must be added from the source experiment folders before the repository can be described as fully reproducible.

## Research disclaimer

MIRAGE is provided for research and educational use. It is not a production security product. Do not use experimental scores or static graph-removal results as justification for automatically terminating processes on operational systems.
