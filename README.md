# MIRAGE

**MIRAGE** is a research prototype exploring provenance-guided cyberattack investigation and experimental cyber defence.

This repository is intentionally limited to the three Google Colab notebooks supplied for this project, plus this README. The notebooks are the primary research record; their saved cell outputs contain the results available in the uploaded files.

## Project contents

The supplied notebooks cover two related but distinct experimental strands:

1. **THEIA_E3 provenance analysis** — an empirical pipeline using Linux provenance records from the PIDSMaker THEIA_E3 dataset. It studies cross-campaign process attribution (P1), resource-mediated provenance paths and intervention candidates (P2), a safety-supervisor experiment (P3), and a later counterfactual graph-removal experiment (V4).
2. **Adaptive cyber-deception with PPO** — a Gymnasium simulation in which a Proximal Policy Optimization (PPO) agent selects among monitoring, honeyfile deployment, resource throttling, and process-containment actions. The simulator is synthetic and does not control a real operating system.

These are parts of one MIRAGE research project, but they are not a single integrated, deployed defence system. In particular, the PPO simulator is not the same experiment as the THEIA_E3 provenance pipeline.

## Colab notebooks

The original uploaded files should be placed in the `notebooks/` folder without editing their contents:

| Notebook | Contents |
|---|---|
| `MIRAGE T1.ipynb` | Main combined notebook. Includes the MIRAGE v2 synthetic PPO experiment and the THEIA_E3 provenance pipeline, followed by P2 diagnostics/path analysis, candidate audit, and V4 counterfactual analysis. |
| `MIRAGE_Active_Defense_RL_Colab(1).ipynb` | PPO-based synthetic cyber-deception simulator, with environment validation, training, a training curve, and a five-episode evaluation. |
| `MIRAGE_Active_Defense_RL_Colab(2).ipynb` | An identical copy of the preceding notebook, as supplied. It is retained to preserve the uploaded files; it is not an independent experiment or result. |

The two `MIRAGE_Active_Defense_RL_Colab` files were checked and are byte-for-byte identical.

## Results and reproducibility notes

- Saved outputs, tables, and figures that were present in the uploaded notebooks remain embedded in their notebook cells.
- Some notebook cells write additional CSV, image, model, or report files into the temporary Google Colab `/content` directory when run. Those runtime-generated files are not separate repository files unless they are explicitly uploaded.
- The saved V4 cell in `MIRAGE T1.ipynb` currently contains a `NameError`: it reports that required earlier-pipeline variables (`FOLD_MODELS`, `p2_paths_df`, `BENIGN_TRAIN_METADATA`, `benign_train_features`, and `model_scores`) are unavailable. Treat that V4 output as an incomplete run, not as a successful experiment. Its prerequisites must be created in the same Colab runtime before rerunning it.
- The notebooks have not been independently rerun as part of this repository upload. Their saved outputs are preserved as supplied and should not be interpreted as a fresh validation.

## Important scope and safety limitations

- The PPO cyber-deception environment is an **in-memory synthetic simulation**. It does not inspect or modify the Colab host, real files, real processes, credentials, or network traffic.
- The THEIA_E3 intervention experiments are **offline provenance-graph analyses**. Removing a node in an analysis graph is not equivalent to terminating a real process or containing a real attack.
- The notebooks do not provide a live Linux/eBPF deployment or production-ready endpoint protection.

## Opening the notebooks in Google Colab

1. Upload the three original `.ipynb` files into the `notebooks/` folder in this repository.
2. Open a notebook on GitHub and choose **Open in Colab** (or open Colab and use **File → Open notebook → GitHub**).
3. In Colab, choose **File → Save a copy in Drive** before running experiments.
4. Use a fresh runtime and follow the notebook's cell order. The later P2/V4 cells in `MIRAGE T1.ipynb` depend on objects created by earlier pipeline cells.

Do not treat the two identical Active Defense notebooks as separate runs. Keep the saved notebook outputs when uploading; they are part of the supplied research record.
