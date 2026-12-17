# MIRAGE
### Provenance-Guided Threat Attribution and Experimental Cyber Defence

**MIRAGE is one research prototype.** P1, P2, V4, P3 and PPO are experimental components within that project, not separate MIRAGE systems.

MIRAGE explores how operating-system provenance records can support attack attribution, resource-mediated path investigation, counterfactual graph analysis and safer defensive decisions. A separate experimental track studies adaptive cyber-deception using Proximal Policy Optimization (PPO) in a synthetic simulator.

The repository keeps the two research tracks clearly distinguished:

- **Real-data provenance track:** offline analysis of the PIDSMaker THEIA_E3 dataset.
- **Synthetic PPO track:** an in-memory Gymnasium environment. It is not trained on THEIA_E3 and does not control a real operating system.

Neither track is a deployed Linux defence system.

## Start here

For the main real-data research pipeline, open **[`notebooks/MIRAGE_final_code_.ipynb`](notebooks/MIRAGE_final_code_.ipynb)**. Its saved outputs show P1, missing-telemetry experiments, resource-mediated P2, P3 and V4 reaching the final completion messages.

For the separate synthetic reinforcement-learning experiment, open **[`notebooks/MIRAGE_Active_Defense_RL_Colab.ipynb`](notebooks/MIRAGE_Active_Defense_RL_Colab.ipynb)**.

The original/earlier combined notebook **[`notebooks/MIRAGE T1.ipynb`](notebooks/MIRAGE%20T1.ipynb)** is retained as an experiment record. Its saved output includes a Hugging Face API `TypeError` in the dataset-download cell and a later V4 `NameError` caused by unavailable earlier-pipeline variables. It is not the recommended starting point.

Two additional earlier reference notebooks are in [`notebooks/archive/`](notebooks/archive/). Their companion Python exports are in [`scripts/`](scripts/). The PPO reference script is explicitly not the source that generated the later PPO v2 results.

## Research questions and components

| Component | Research question / evaluation |
|---|---|
| **P1 — Cross-campaign attribution** | Can an engineered-feature Random Forest trained on one THEIA_E3 attack campaign rank known malicious process nodes in the other campaign? How do aggregate and graph-context features compare? |
| **Missing telemetry** | How does P1 attribution ranking change when randomly deleting increasing fractions of recorded events? |
| **P2 — Resource-mediated paths** | Can observed process, file and network-flow relationships help investigate candidate process-to-process paths? |
| **V4 — Counterfactual graph analysis** | How does static directed-graph reachability change when selected candidate nodes are removed from an offline graph copy? |
| **P3 — Intervention safety** | How do no-supervisor, heuristic and strict safety-gate policies trade malicious-process capture against benign false actions and abstention? |
| **PPO — Synthetic cyber-deception** | Can a PPO policy learn among monitoring, deception, resource throttling and simulated containment actions in a synthetic environment? |

These metrics evaluate different tasks. **They must not be combined into one MIRAGE performance score.**

## Main recorded results

The figures below are transcribed from the saved project result files and notebook outputs. They are not the result of a new end-to-end rerun performed during repository preparation.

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

Graph-context features do **not** improve mean Average Precision in these folds. The low Precision@5% is an important weakness despite the high ROC-AUC.

### Missing telemetry

Aggregate AP declines from **0.5047 at 0% event loss to 0.0402 at 70% event loss**. The graph-context AP declines from 0.3821 to 0.0364. Non-zero dropout settings were repeated three times per fold; the 0% baseline was run once. This is a random event-deletion stress test, not a realistic model of correlated outage or adversarial sensor suppression.

### P2 and V4

P2 labelled-source precision at K=10/25/50 was Fold 1 **1.00/0.76/0.48** and Fold 2 **0.00/0.32/0.64**. The reported deduplicated path-record counts were 716 and 25,329 by fold. Labelled-source precision is not path-level precision or a complete causal-path detection score.

V4 reported **298/300 (99.33%)** disconnected sampled pairs for candidate 284406 and **300/300 (100%)** for candidate 216933. These are static graph-reachability changes, not evidence that a real attack was prevented or a process was contained.

### P3 — Safety trade-off

| Policy | Malicious-process capture | Benign false-action rate | Abstention |
|---|---:|---:|---:|
| No supervisor | 76.01% | 0.0825% | 0% |
| Heuristic gate | 66.74% | 0.0515% | 0% |
| Strict supervisor | 1.06% | 0% | 97.76% |

The strict supervisor is too conservative in this recorded clean-telemetry result: it largely avoids false actions by abstaining almost all the time.

### PPO v2 — Synthetic simulation

The recorded v2 run used 131,072 training timesteps, eight parallel environments and a 45-step horizon. Five policies were evaluated over five scenarios, with 20 episodes per policy/scenario (500 evaluations total).

For MIRAGE PPO, the recorded results were **2.5% attacker compromise**, **72.5% containment**, **25% survival to the episode horizon**, **84.3% mean final attack progress**, **16.6% benign interventions per step**, and **100% benign false termination** in the benign evaluation episodes. This is a major safety failure; the simulator is synthetic and the figures do not establish real-world defence effectiveness.

Full result tables are in [`results/tables/`](results/tables/), and the preserved v2 log is in [`results/experiment_logs/`](results/experiment_logs/).

## Dataset and protocol

The real-data track uses the preprocessed **PIDSMaker THEIA_E3** dataset. The dataset publication lists approximately 44.4 million events and a 0.71 GB dataset artifact. MIRAGE's sampled run processed:

| Split / campaign | Events processed | Graph nodes |
|---|---:|---:|
| Benign training sample (3–5 April 2018) | 240,000 | 54,263 |
| Benign validation sample (9 April 2018) | 120,000 | 16,429 |
| Benign test sample (13 April 2018) | 120,000 | 31,673 |
| Browser Extension (12 April 2018) | 259,680 | 35,281 |
| Firefox Backdoor (10 April 2018) | 223,029 | 12,903 |

**Split discrepancy:** the published ORTHRUS protocol lists 2–8 April 2018 as its training period. The current MIRAGE extraction reported zero events for 2, 6, 7 and 8 April and sampled training data only from 3–5 April. The current results must therefore not be described as an exact reproduction of the published split. See [`docs/dataset-and-protocol.md`](docs/dataset-and-protocol.md).

Raw THEIA_E3 data are not committed to this repository. The notebook retrieves the dataset from Hugging Face. Follow the dataset and third-party licence/terms.

## Comparison with published research

MIRAGE appears as **one row** in the comparison, with P1, missing telemetry, P2, V4, P3 and PPO grouped in the same cell. Published systems appear on separate rows.

See:
- [Research comparison table](docs/research-comparison-table.md)
- [Machine-readable comparison CSV](results/tables/research_comparison.csv)
- [Literature discussion and source links](docs/literature-comparison.md)

These are task-specific measurements, not a common leaderboard: MIRAGE P1 uses sampled attack-window nodes and separate benign FPR; ORTHRUS reports standard test-population attribution; MotifTrace evaluates edge/path reconstruction; PIDSMaker reports its own benchmark metric; SDTED evaluates graph-structure similarity; PPO uses a synthetic simulator.

## Repository map

```text
MIRAGE/
├── README.md
├── LICENSE
├── CITATION.cff
├── .gitignore
├── requirements-theia.txt
├── requirements-ppo.txt
├── notebooks/
│   ├── MIRAGE T1.ipynb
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

The SVG figures in this repository are **summary-derived visualisations** of the recorded tables. They are not claimed to be original plots exported from the experiment runtime. Notebook plots and rich outputs remain embedded in the notebooks.

## Open in Google Colab

1. Open a notebook file in GitHub.
2. Choose **Open in Colab** (or visit [Google Colab](https://colab.research.google.com/) and choose **File → Open notebook → GitHub**).
3. Select the `NimraRahman/MIRAGE` repository and the notebook.
4. In Colab, use **File → Save a copy in Drive** before editing or running.
5. Run cells in order in a fresh runtime. The later P2/V4 sections depend on earlier pipeline variables.

New outputs saved under Colab's `/content` folder are temporary. Download any result files that should be preserved, then upload them explicitly to GitHub.

## Reproducibility status and limitations

- Notebook outputs are preserved as supplied; they have not been independently rerun as part of preparing this repository.
- The exact PPO v2 Python source that generated the 131,072-timestep / 500-evaluation result table was not recovered. The included PPO Python export and archived notebook are an earlier reference implementation (30,000 timesteps, one environment, 40-step horizon, five narrated episodes), not a reproduction of v2.
- The uploaded T1 notebook has a saved Hugging Face API error and an incomplete V4 cell. Use the final-code notebook for the primary provenance workflow.
- P1 uses an engineered-feature Random Forest, not a GNN. Graph-context features are engineered features, not a graph-neural-network model.
- P2 is exploratory path investigation without complete edge-level causal ground truth.
- V4 uses static graph reachability and sampled pairs; it does not enforce timestamp-ordered alternative paths.
- P3's strict gate abstains excessively.
- PPO v2 has a 100% benign false-termination rate in its recorded benign evaluation; this is not a safe policy result.
- The requirements files specify compatible version ranges, not a historical lockfile.
- The repository does not contain raw datasets, complete per-node prediction exports, trained model weights, or a live endpoint-protection deployment.

See [limitations and future work](docs/limitations-and-future-work.md) and [code/reproducibility status](docs/code-and-reproducibility-status.md).

## Licence and citation

The existing [LICENSE](LICENSE) file is retained. Check the dataset and third-party component terms separately before redistribution. Citation metadata are in [CITATION.cff](CITATION.cff).
