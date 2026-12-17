# MIRAGE - Multi-Source Intrusion Recognition and Adaptive Graph-based Evaluation
*A Provenance-Guided Prototype for Threat Attribution and Experimental Adaptive Cyber Defence*

I developed MIRAGE to explore how operating-system provenance records can support attack attribution, resource-mediated path investigation, counterfactual graph analysis and safer defensive decisions. I also built a separate experimental track to study adaptive cyber-deception using Proximal Policy Optimization (PPO) in a synthetic simulator.

I keep these two tracks separate because they use different data and evaluate different things:

- **Real-data provenance track:** offline analysis of the PIDSMaker THEIA_E3 dataset.
- **Synthetic PPO track:** an in-memory Gymnasium environment. It is not trained on THEIA_E3 and does not control a real operating system.

MIRAGE is a research prototype, not a deployed Linux defence system.

## Where to start

For the main provenance experiments, open **[MIRAGE final code notebook](notebooks/MIRAGE_final_code_.ipynb)**. Its saved outputs include the P1, missing-telemetry, P2, P3 and V4 completion messages.

For my separate synthetic reinforcement-learning experiment, open **[MIRAGE Active Defense RL notebook](notebooks/MIRAGE_Active_Defense_RL_Colab.ipynb)**.

I have kept two earlier reference notebooks in [notebooks/archive/](notebooks/archive/). Their companion Python exports are in [scripts/](scripts/). The earlier PPO reference script is not the source that generated my later PPO v2 results.

## What I set out to investigate

| Component | Question I investigated |
|---|---|
| **P1 — Cross-campaign attribution** | Can an engineered-feature Random Forest trained on one THEIA_E3 attack campaign rank known malicious process nodes in the other campaign? How do aggregate and graph-context features compare? |
| **Missing telemetry** | How does P1 attribution ranking change when I randomly delete increasing fractions of recorded events? |
| **P2 — Resource-mediated paths** | Can observed process, file and network-flow relationships help me investigate candidate process-to-process paths? |
| **V4 — Counterfactual graph analysis** | How does static directed-graph reachability change when I remove selected candidate nodes from an offline graph copy? |
| **P3 — Intervention safety** | How do no-supervisor, heuristic and strict safety-gate policies trade malicious-process capture against benign false actions and abstention? |
| **PPO — Synthetic cyber-deception** | Can a PPO policy learn to choose among monitoring, deception, resource throttling and simulated containment actions in a synthetic environment? |

These experiments measure different tasks. I do not combine their metrics into one MIRAGE performance score.

## Main recorded results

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

## How I compare the work with published research

I represent MIRAGE as **one row** in the comparison, with P1, missing telemetry, P2, V4, P3 and PPO grouped together. Published systems appear on separate rows.

- [Research comparison table](docs/research-comparison-table.md)
- [Machine-readable comparison CSV](results/tables/research_comparison.csv)
- [Literature discussion and source links](docs/literature-comparison.md)

These are task-specific measurements, not a common leaderboard. My P1 uses sampled attack-window nodes and a separate benign FPR; ORTHRUS reports standard test-population attribution; MotifTrace evaluates edge/path reconstruction; PIDSMaker reports its own benchmark metric; SDTED evaluates graph-structure similarity; and PPO uses my synthetic simulator.

## Repository layout

```text
MIRAGE/
├── README.md
├── LICENSE
├── CITATION.cff
├── .gitignore
├── requirements-theia.txt
├── requirements-ppo.txt
├── notebooks/
│   ├── MIRAGE_Active_Defense_RL_Colab.ipynb
│   ├── MIRAGE_final_code_.ipynb
│   └── archive/
│       ├── MIRAGE_THEIA_E3_Complete_Pipeline.ipynb
│       └── MIRAGE_PPO_Simulator_Earlier_Reference.ipynb
├── scripts/
│   ├── theia_e3_pipeline.py
│   └── ppo_simulator_earlier_reference.py
├── docs/
│   ├── methodology.md
│   ├── dataset-and-protocol.md
│   ├── results.md
│   ├── research-comparison-table.md
│   ├── literature-comparison.md
│   ├── limitations-and-future-work.md
│   └── code-and-reproducibility-status.md
└── results/
    ├── README.md
    ├── tables/
    ├── figures/
    └── experiment_logs/
```

The SVG figures are summary-derived visualisations that I generated from the recorded tables. I do not claim they are the original plots exported from the experiment runtime. The notebook plots and rich outputs remain embedded in the notebooks.

## Running the notebooks in Google Colab

1. Open a notebook file in GitHub.
2. Choose **Open in Colab**, or visit [Google Colab](https://colab.research.google.com/) and choose **File → Open notebook → GitHub**.
3. Select the `NimraRahman/MIRAGE` repository and the notebook.
4. In Colab, choose **File → Save a copy in Drive** before editing or running.
5. Run the cells in order in a fresh runtime. The later P2/V4 sections depend on variables created by earlier pipeline sections.

New outputs saved under Colab's `/content` folder are temporary. Download any result files you want to preserve, then upload them explicitly to GitHub.

## Reproducibility status and limitations

- I preserved the notebook outputs as supplied; I have not independently rerun the notebooks end-to-end while preparing this repository.
- I could not recover the exact PPO v2 Python source that generated the 131,072-timestep / 500-evaluation result table. The included PPO Python export and archived notebook are earlier reference implementations (30,000 timesteps, one environment, 40-step horizon, five narrated episodes), not reproductions of v2.
- P1 uses an engineered-feature Random Forest, not a GNN. My graph-context features are engineered features, not a graph-neural-network model.
- P2 is exploratory path investigation without complete edge-level causal ground truth.
- V4 uses static graph reachability and sampled pairs; it does not enforce timestamp-ordered alternative paths.
- My P3 strict gate abstains excessively.
- PPO v2 has a 100% benign false-termination rate in its recorded benign evaluation; I do not consider this a safe policy result.
- The requirements files specify compatible version ranges, not a historical lockfile.
- I have not included raw datasets, complete per-node prediction exports, trained model weights, or a live endpoint-protection deployment.

For the detailed discussion, see [limitations and future work](docs/limitations-and-future-work.md) and [code/reproducibility status](docs/code-and-reproducibility-status.md).

## Licence and citation

I retained the existing [LICENSE](LICENSE). Please check the dataset and third-party component terms separately before redistribution. Citation metadata are in [CITATION.cff](CITATION.cff).
