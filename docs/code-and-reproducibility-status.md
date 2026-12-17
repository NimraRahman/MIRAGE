# Code and reproducibility status

## Main user-supplied notebooks

| File | Saved state | Role |
|---|---|---|
| `notebooks/MIRAGE_final_code_.ipynb` | Valid notebook JSON; saved output includes the final P1–P3, P2 and V4 completion messages; no saved error output was identified in the inspected outputs. | Main provenance-analysis notebook and recommended starting point. |
| `notebooks/MIRAGE_Active_Defense_RL_Colab.ipynb` | Valid notebook JSON; saved training and evaluation outputs are present. | Synthetic PPO reference notebook with a 5-episode narrated evaluation. |
| `notebooks/MIRAGE T1.ipynb` | Valid notebook JSON; saved outputs include a Hugging Face API `TypeError` and a later V4 `NameError`. | Earlier combined experiment record; not the recommended starting point. |

The repository preserves the saved notebook outputs. These notebooks have not been independently rerun end-to-end during repository preparation.

## Recovered Python exports

- `scripts/theia_e3_pipeline.py` is a recovered Python export of the THEIA_E3 provenance pipeline. It includes the empirical attribution, missing-event, resource-mediated P2, safety and counterfactual analysis stages. It passed Python syntax compilation during the earlier packaging check.
- `scripts/ppo_simulator_earlier_reference.py` exports an earlier synthetic PPO simulator. It passed Python syntax compilation during the earlier packaging check. Its configuration is 30,000 training timesteps, one vectorized environment, a 40-step horizon and five narrated evaluation episodes.

The recovered reference notebooks are stored in `notebooks/archive/`. They are retained for provenance and should not be confused with the current main notebooks.

## PPO v2 source recovery

The exact PPO v2 source code that generated the recorded 131,072-timestep / 500-policy-scenario-evaluation result table was not recovered in the available files. This repository includes:

- `results/experiment_logs/ppo_v2_console_output_2026-12-10.log`;
- `results/tables/ppo_v2_policy_comparison.csv`;
- an earlier PPO notebook and Python export, clearly labelled as reference code.

The earlier reference implementation is **not** a substitute for the exact v2 source and must not be described as reproducing its results.

## Runtime and data availability

- Raw THEIA_E3 data are not committed. The main notebook retrieves data from the PIDSMaker Hugging Face repository.
- Trained model weights, complete per-node scores, complete raw P2/P3/V4 exports and all run-specific artifacts are not included as standalone files.
- Saved Colab outputs are preserved inside the notebooks; Colab files written under `/content` are not automatically transferred to GitHub.
- The two requirements files define compatible version ranges; they are not an exact historical environment lockfile.
- The dataset split discrepancy is documented in `docs/dataset-and-protocol.md`.

## Validation scope

The earlier packaging checks verified Python syntax and notebook JSON structure. This repository update additionally checked the GitHub file tree and source file upload operations. No full dataset download, training run, or end-to-end evaluation was performed as part of this repository update.
