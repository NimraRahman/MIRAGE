# MIRAGE
### Provenance-Guided Threat Attribution and Experimental Cyber Defence

MIRAGE is a research prototype that investigates how operating-system provenance records can support cyberattack attribution, resource-mediated attack-path analysis, and safer defensive decision-making. A related experimental strand studies adaptive cyber-deception using Proximal Policy Optimization (PPO) in a synthetic environment.

This repository intentionally contains the three Colab notebooks supplied for the project, the project README, and the existing license. The notebooks preserve their saved outputs as the research record.

## Repository contents

| File | Purpose |
|---|---|
| [MIRAGE_final_code_.ipynb](MIRAGE_final_code_.ipynb) | Main corrected THEIA_E3 provenance-analysis notebook. Contains cross-campaign attribution (P1), missing-event experiments, resource-mediated provenance path analysis (P2), safety-supervisor experiments (P3), and V4 counterfactual graph intervention. Its saved output reports that the complete pipeline finished. |
| [MIRAGE_Active_Defense_RL_Colab.ipynb](MIRAGE_Active_Defense_RL_Colab.ipynb) | PPO-based adaptive cyber-deception simulator using a synthetic, in-memory environment. Includes environment validation, training, a training-reward curve, and a five-scenario evaluation. |
| [MIRAGE T1.ipynb](MIRAGE%20T1.ipynb) | Earlier combined notebook containing the synthetic PPO experiment and an earlier THEIA_E3 pipeline/P2/V4 analysis sequence. Some saved cells are incomplete; see the status note below. |

## Research components

### 1. Provenance-based threat attribution and analysis

The corrected pipeline in `MIRAGE_final_code_.ipynb` uses the PIDSMaker **THEIA_E3** provenance dataset and investigates three research questions:

- **P1 — Cross-campaign attribution:** evaluates whether process/provenance features help distinguish known attack processes across the Browser Extension and Firefox Backdoor campaigns. The notebook also simulates missing telemetry by deleting observed events.
- **P2 — Resource-mediated provenance paths:** examines process-to-process relationships through shared files and network-flow nodes, then audits candidate processes using observed provenance paths.
- **P3 — Safety-constrained decisions:** compares intervention decisions with and without a separate safety supervisor, including the rate at which the supervisor abstains.

The notebook also includes **V4 — Counterfactual provenance intervention**, which removes candidate nodes from copies of the observed provenance graphs and measures changes in sampled graph reachability.

These are offline dataset and graph experiments. They do not terminate live processes or contain a real attack.

### 2. Adaptive cyber-deception using PPO

The PPO notebook defines a synthetic Gymnasium environment with simulated attacker behaviour and defensive actions such as monitoring, serving a decoy file, throttling resources, and terminating a simulated process. It validates the environment, trains a PPO policy, plots training rewards, and evaluates five scenarios.

**Safety boundary:** the simulator uses in-memory Python state. It does not inspect or modify the Colab host, real operating-system processes, files, credentials, or network traffic. It is not a live endpoint-protection implementation.

The PPO simulator and the THEIA_E3 provenance pipeline are related strands of the MIRAGE research project, but they are separate experiments and are not presented as one integrated deployed system.

## Which notebook should I open?

Start with **`MIRAGE_final_code_.ipynb`** for the main provenance-based research pipeline (P1, P2, P3, and V4).

Open **`MIRAGE_Active_Defense_RL_Colab.ipynb`** for the separate synthetic PPO cyber-deception simulator.

Use **`MIRAGE T1.ipynb`** as an earlier combined experiment record. In its saved output:
- the THEIA_E3 download step stops with `TypeError: HfApi.dataset_info() got an unexpected keyword argument 'repo_type'`;
- the later V4 cell reports a `NameError` because variables from the earlier pipeline are unavailable.

These saved errors are documented rather than hidden. The corrected provenance workflow and its completed saved outputs are in `MIRAGE_final_code_.ipynb`.

## Running the notebooks in Google Colab

1. Open the notebook file above on GitHub.
2. Click **Open in Colab** if the button is available, or open [Google Colab](https://colab.research.google.com/) and select **File → Open notebook → GitHub**.
3. Select the `NimraRahman/MIRAGE` repository and choose the notebook.
4. In Colab, select **File → Save a copy in Drive** before making changes or running a fresh experiment.
5. Run cells in order. The provenance notebook downloads/loads THEIA_E3 and installs its required packages; the PPO notebook also installs its own packages.

A fresh run may produce outputs and artifacts in the temporary Colab runtime. Files saved under `/content` are not automatically committed to this GitHub repository. Download any additional result files you intend to preserve and upload them explicitly.

## Reproducibility and interpretation

- Saved notebook outputs are preserved as uploaded; they are not a guarantee that a fresh run will reproduce the same results in a new Colab runtime.
- The notebooks have not been independently re-executed as part of this GitHub upload.
- The THEIA_E3 missing-telemetry experiment simulates event deletion. It is not a complete model of realistic or adversarial telemetry loss.
- Ground-truth labels and evaluation populations have limitations described in the provenance notebook. Interpret precision, recall, ranking, and attribution metrics in the context of the notebook's specific split and labels.
- P2 and V4 analyse observed/offline provenance graphs. A candidate score or a change in graph reachability is not evidence that a real-world attack would be stopped.
- The synthetic PPO simulator is not evidence of effectiveness on real operating-system telemetry.

## Scope

This repository is limited to the three supplied Colab notebooks and the documentation needed to explain them. It does not currently include raw THEIA_E3 dataset files, independently exported result tables, separate model files, or a live defence/deployment package.
