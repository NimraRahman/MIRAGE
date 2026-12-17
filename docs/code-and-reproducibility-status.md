# Code and reproducibility status

## Main notebooks I am keeping

| File | Saved state | Role |
|---|---|---|
| `notebooks/MIRAGE_final_code_.ipynb` | Valid notebook JSON; saved output includes the final P1–P3, P2 and V4 completion messages; no saved error output was identified in the inspected outputs. | My main provenance-analysis notebook and recommended starting point. |
| `notebooks/MIRAGE_Active_Defense_RL_Colab.ipynb` | Valid notebook JSON; saved training and evaluation outputs are present. | My synthetic PPO reference notebook with a 5-episode narrated evaluation. |

I removed the earlier `MIRAGE T1.ipynb` notebook because I do not need it in the main project. I have not treated it as a required part of the reproducibility record.

I preserved the saved outputs in the notebooks I am keeping. I have not independently rerun either notebook end-to-end while preparing this repository.

## Python exports I recovered

- `scripts/theia_e3_pipeline.py` is my recovered Python export of the THEIA_E3 provenance pipeline. It includes the empirical attribution, missing-event, resource-mediated P2, safety and counterfactual analysis stages. It passed Python syntax compilation during the earlier packaging check.
- `scripts/ppo_simulator_earlier_reference.py` exports an earlier synthetic PPO simulator. It passed Python syntax compilation during the earlier packaging check. Its configuration is 30,000 training timesteps, one vectorized environment, a 40-step horizon and five narrated evaluation episodes.

I keep the recovered reference notebooks in `notebooks/archive/`. They are earlier records, not substitutes for the current main notebooks.

## PPO v2 source recovery

I could not recover the exact PPO v2 source code that generated the recorded 131,072-timestep / 500-policy-scenario-evaluation result table. I have included the materials I could recover:

- `results/experiment_logs/ppo_v2_console_output_2026-12-10.log`;
- `results/tables/ppo_v2_policy_comparison.csv`;
- an earlier PPO notebook and Python export, clearly labelled as reference code.

The earlier reference implementation is **not** a substitute for the exact v2 source, and I do not describe it as reproducing those results.

## Runtime and data availability

- I have not committed raw THEIA_E3 data. My main notebook retrieves it from the PIDSMaker Hugging Face repository.
- I have not included trained model weights, complete per-node scores, complete raw P2/P3/V4 exports or all run-specific artifacts as standalone files.
- Saved Colab outputs remain embedded in the notebooks; files written under Colab's `/content` directory are not automatically transferred to GitHub.
- My two requirements files define compatible version ranges; they are not an exact historical environment lockfile.
- I document the dataset split discrepancy in `docs/dataset-and-protocol.md`.

## What I checked

The earlier packaging checks verified Python syntax and notebook JSON structure. During repository preparation, I also checked the GitHub file tree and source-file upload operations. I did not perform a full dataset download, training run or end-to-end evaluation as part of this repository update.
