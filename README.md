# MIRAGE: Multi-Source Intrusion Recognition and Adaptive Graph-based Evaluation

**A Provenance-Guided Prototype for Threat Attribution and Experimental Adaptive Cyber Defence**

I developed MIRAGE to explore how operating-system provenance records can support attack attribution, resource-mediated path investigation, counterfactual graph analysis and safer defensive decisions. I also built a separate experimental track to study adaptive cyber-deception using Proximal Policy Optimization (PPO) in a synthetic simulator.

My main contributions are a cross-campaign provenance-attribution evaluation; stress-testing attribution under incomplete telemetry; investigating resource-mediated process paths; examining static graph counterfactuals; and evaluating the safety trade-offs of defensive intervention policies. In the real-data attribution experiments, the graph-context Random Forest achieved a ROC-AUC of **0.9606** compared with **0.9402** for the aggregate model, improved Recall@5% from **0.7029 to 0.7271**, and reduced the separate benign-process false-positive rate from **0.002578 to 0.000825**. However, its Average Precision decreased from **0.5047 to 0.3821**. In my separate synthetic PPO experiment, the policy achieved **72.5% containment**, but also recorded **100% benign false termination**. These results summarise both the prototype's measured contributions and the limitations that remain.

I used two separate tracks because they use different data and evaluate different things:

- **Real-data provenance track:** offline analysis of the PIDSMaker THEIA_E3 dataset.
- **Synthetic PPO track:** an in-memory Gymnasium environment. It is not trained on THEIA_E3 and does not control a real operating system.

MIRAGE is a research prototype, not a deployed Linux defence system.

## Starting Point

For the main provenance experiments, open **[MIRAGE final code notebook](notebooks/MIRAGE_final_code_.ipynb)**. Its saved outputs include the P1, missing-telemetry, P2, P3 and V4 completion messages.

For my separate synthetic reinforcement-learning experiment, open **[MIRAGE Active Defense RL notebook](notebooks/MIRAGE_Active_Defense_RL_Colab.ipynb)**.

I have kept two earlier reference notebooks in [notebooks/archive/](notebooks/archive/). Their companion Python exports are in [scripts/](scripts/). The earlier PPO reference script is not the source that generated my later PPO v2 results.

## Research Questions Investigation

| Component | Question I investigated |
|---|---|
| **P1 — Cross-campaign attribution** | Can an engineered-feature Random Forest trained on one THEIA_E3 attack campaign rank known malicious process nodes in the other campaign? How do aggregate and graph-context features compare? |
| **Missing telemetry** | How does P1 attribution ranking change when I randomly delete increasing fractions of recorded events? |
| **P2 — Resource-mediated paths** | Can observed process, file and network-flow relationships help me investigate candidate process-to-process paths? |
| **V4 — Counterfactual graph analysis** | How does static directed-graph reachability change when I remove selected candidate nodes from an offline graph copy? |
| **P3 — Intervention safety** | How do no-supervisor, heuristic and strict safety-gate policies trade malicious-process capture against benign false actions and abstention? |
| **PPO — Synthetic cyber-deception** | Can a PPO policy learn to choose among monitoring, deception, resource throttling and simulated containment actions in a synthetic environment? |

These experiments measure different tasks. I do not combine their metrics into one MIRAGE performance score.

##  Contribution Summary of Prototype

I developed MIRAGE as a multi-track research prototype to examine several stages of provenance-guided intrusion recognition and experimental cyber defence. Its real-data THEIA_E3 track and synthetic PPO track are separate experiments; they do not form a single deployed or end-to-end defence system.

| Contribution | Implementation and Evaluation | Evidence |
|---|---|---|
| **Cross-campaign provenance attribution** | I compared aggregate and graph-context engineered features using Random Forest models. | Graph context increased ROC-AUC from **0.9402 to 0.9606**, increased Recall@5% from **0.7029 to 0.7271**, and reduced the separate benign-process FPR from **0.002578 to 0.000825** (about a **68% relative reduction**). Average Precision decreased from 0.5047 to 0.3821, so graph context did not improve every metric. |
| **Evaluation under incomplete telemetry** | I tested attribution performance while randomly removing increasing fractions of recorded events. | Aggregate AP declined from **0.5047 to 0.0402** at 70% event loss; graph-context AP declined from 0.3821 to 0.0364. This measures random event deletion, not correlated outages or adversarial telemetry suppression. |
| **Resource-mediated path investigation** | I explored process-to-process relationships through process, file and network-flow records. | Labelled-source precision at K=10/25/50 was **1.00/0.76/0.48** in Fold 1 and **0.00/0.32/0.64** in Fold 2. These are source-selection results, not path-level precision; complete edge-level causal ground truth is unavailable. |
| **Counterfactual graph analysis** | I examined static directed-graph reachability after removing selected candidate nodes from an offline graph copy. | **298/300 (99.33%)** and **300/300 (100%)** sampled pairs became disconnected for the two tested candidates. These results describe static reachability changes, not real-world containment or prevention. |
| **Defensive intervention safety** | I compared no-supervisor, heuristic and strict-gate policies using malicious-process capture, benign false actions and abstention. | The no-supervisor policy captured **76.01%** of known malicious processes with a **0.0825%** benign false-action rate. The strict gate recorded **0%** benign false actions but captured only **1.06%** of malicious processes and abstained **97.76%** of the time. This exposes a safety-versus-coverage trade-off. |
| **Synthetic adaptive cyber-deception** | In a separate Gymnasium simulator, I evaluated a PPO policy choosing among simulated monitoring, deception, throttling and containment actions. | The recorded PPO v2 evaluation reported **72.5% containment** and **2.5% compromise**, but also **100% benign false termination**. These synthetic results do not establish effectiveness on real operating systems. |

Taken together, these experiments provide a broad empirical investigation of provenance attribution, incomplete telemetry, graph-based investigation and defensive decision-making. They also identify current limitations in attribution precision, telemetry resilience, path-level validation and benign-system safety.

## Results

I transcribed the figures below from the saved project result files and notebook outputs. I have not performed a new end-to-end rerun as part of preparing this repository.

### P1 — Mean cross-campaign attribution

| Metric | Aggregate Random Forest | Graph-context Random Forest |
|---|---:|---:|
| Average Precision | **0.5047** | 0.3821 |
| ROC-AUC | 0.9402 | **0.9606** |
| F1 | **0.1228** | 0.1152 |
| Balanced accuracy | 0.8191 | 0.8196 |
| Precision@5% | 0.0405 | 0.0408 |
| Recall@5% | 0.7029 | **0.7271** |
| Benign-process FPR (separate benign test) | 0.002578 | **0.000825** |

In these folds, adding graph-context features did not improve mean Average Precision. The low Precision@5% is an important weakness despite the high ROC-AUC.

### Missing telemetry

Aggregate AP declined from **0.5047 at 0% event loss to 0.0402 at 70% event loss**. Graph-context AP declined from 0.3821 to 0.0364. I repeated non-zero dropout settings three times per fold; I ran the 0% baseline once. This is a random event-deletion stress test, not a realistic model of correlated outage or adversarial sensor suppression.

### P2 and V4

For P2, labelled-source precision at K=10/25/50 was Fold 1 **1.00/0.76/0.48** and Fold 2 **0.00/0.32/0.64**. The recorded deduplicated path-record counts were 716 and 25,329 by fold. This is labelled-source precision, not path-level precision or a complete causal-path detection score.

For V4, I recorded **298/300 (99.33%)** disconnected sampled pairs for candidate 284406 and **300/300 (100%)** for candidate 216933. These are static graph-reachability changes, not evidence that a real attack was prevented or a process was contained.

### P3 — Safety trade-off

| Policy | Malicious-process capture | Benign false-action rate | Abstention |
|---|---:|---:|---:|
| No supervisor | 76.01% | 0.0825% | 0% |
| Heuristic gate | 66.74% | 0.0515% | 0% |
| Strict supervisor | 1.06% | 0% | 97.76% |

My strict supervisor was too conservative in this recorded clean-telemetry result: it largely avoided false actions by abstaining almost all the time.

### PPO v2 — Synthetic simulation

My recorded v2 run used 131,072 training timesteps, eight parallel environments and a 45-step horizon. I evaluated five policies over five scenarios, with 20 episodes per policy/scenario (500 evaluations total).

For MIRAGE PPO, the recorded results were **2.5% attacker compromise**, **72.5% containment**, **25% survival to the episode horizon**, **84.3% mean final attack progress**, **16.6% benign interventions per step**, and **100% benign false termination** in the benign evaluation episodes. The false-termination result is a major safety failure. This simulator is synthetic, so these figures do not establish real-world defence effectiveness.

Full result tables are in [results/tables/](results/tables/), and I preserved the v2 log in [results/experiment_logs/](results/experiment_logs/).

## Dataset and protocol

For the real-data track, I used the preprocessed **PIDSMaker THEIA_E3** dataset. The dataset publication lists approximately 44.4 million events and a 0.71 GB dataset artifact. The sampled run recorded in my outputs processed:

| Split / campaign | Events processed | Graph nodes |
|---|---:|---:|
| Benign training sample (3–5 April 2018) | 240,000 | 54,263 |
| Benign validation sample (9 April 2018) | 120,000 | 16,429 |
| Benign test sample (13 April 2018) | 120,000 | 31,673 |
| Browser Extension (12 April 2018) | 259,680 | 35,281 |
| Firefox Backdoor (10 April 2018) | 223,029 | 12,903 |

**Split discrepancy:** the published ORTHRUS protocol lists 2–8 April 2018 as its training period. My current extraction reported zero events for 2, 6, 7 and 8 April and sampled training data only from 3–5 April. I therefore do not describe my current results as an exact reproduction of the published split. See [docs/dataset-and-protocol.md](docs/dataset-and-protocol.md).

I have not committed raw THEIA_E3 data to this repository. The notebook retrieves the dataset from [Hugging Face](https://huggingface.co/datasets/pidsmaker/datasets). Follow the dataset and third-party licence/terms.

## Comparison with Related Research

I represent MIRAGE as **one row** in the comparison, with P1, missing telemetry, P2, V4, P3 and PPO grouped together. Published systems appear on separate rows.

- [Research comparison table](docs/research-comparison-table.md)
- [Machine-readable comparison CSV](results/tables/research_comparison.csv)
- [Literature discussion and source links](docs/literature-comparison.md)

These are task-specific measurements, not a common leaderboard. My P1 uses sampled attack-window nodes and a separate benign FPR; ORTHRUS reports standard test-population attribution; MotifTrace evaluates edge/path reconstruction; PIDSMaker reports its own benchmark metric; SDTED evaluates graph-structure similarity; and PPO uses my synthetic simulator.

## Running the notebooks in Google Colab

1. Open a notebook file in GitHub.
2. Choose **Open in Colab**, or visit [Google Colab](https://colab.research.google.com/) and choose **File → Open notebook → GitHub**.
3. Select the `NimraRahman/MIRAGE` repository and the notebook.
4. In Colab, choose **File → Save a copy in Drive** before editing or running.
5. Run the cells in order in a fresh runtime. The later P2/V4 sections depend on variables created by earlier pipeline sections.

New outputs saved under Colab's `/content` folder are temporary. Download any result files you want to preserve, then upload them explicitly to GitHub.

## Reproducibility status and limitations

- P1 uses an engineered-feature Random Forest, not a GNN. My graph-context features are engineered features, not a graph-neural-network model.
- P2 is exploratory path investigation without complete edge-level causal ground truth.
- V4 uses static graph reachability and sampled pairs, it does not enforce timestamp-ordered alternative paths.
- My P3 strict gate abstains excessively.
- PPO v2 has a 100% benign false-termination rate in its recorded benign evaluation.

## Licence and citation

I retained the existing [LICENSE](LICENSE). Please check the dataset and third-party component terms separately before redistribution. Citation metadata are in [CITATION.cff](CITATION.cff).

## Relationship to the Evidence-Assured AI Cyber Defence Research Programme

MIRAGE contributes to my research on **provenance-guided threat attribution, investigation and response safety**. Its real-data track examines cross-campaign attribution, graph context, incomplete telemetry, resource-mediated investigation and intervention trade-offs. Its synthetic PPO cyber-deception simulator is a separate experimental track.

Within the broader programme, MIRAGE addresses what a security system can infer from provenance evidence and how defensive decisions can produce both beneficial and harmful outcomes. The findings also motivate explicit treatment of uncertainty, abstention and additional evidence acquisition.

**Current boundary:** the real-data provenance experiments and synthetic PPO simulator are separate. Static graph counterfactuals do not demonstrate real-world attack prevention, and the PPO simulator is not a deployed operating-system defence. MIRAGE results should not be combined with NEXUS metrics without harmonising data, labels, splits and evaluation definitions.

Related work: [NEXUS](https://github.com/NimraRahman/NEXUS) investigates observation reliability and evidence acquisition. The proposed coordinated study is described in the [Evidence-Assured AI Cyber Defence research programme](https://github.com/NimraRahman/NimraRahman/tree/main/research-programme).

## Reproducibility audit

See the [MIRAGE reproducibility audit](docs/reproducibility-audit.md) for the current record of dataset and code provenance, baseline comparability, limited repetitions, missing PPO v2 source, robustness gaps and required validation.

For every new experiment, retain a completed copy of the [run-manifest template](run-manifest.template.yaml) with the run outputs.
