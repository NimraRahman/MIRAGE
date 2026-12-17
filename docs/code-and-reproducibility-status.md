# Code and reproducibility status

## Files now included on this documentation branch

The following recovered original research materials have been added:

| Path | Contents | Reproducibility note |
|---|---|---|
| `notebooks/MIRAGE_THEIA_E3_Complete_Pipeline.ipynb` | Main one-code-cell THEIA_E3 pipeline covering attribution, missing telemetry, resource-mediated P2, V4, and P3 | Recovered notebook; not rerun during repository preparation |
| `scripts/theia_e3_pipeline.py` | Python export of the same main pipeline | Recovered source; not rerun end-to-end during repository preparation |
| `notebooks/MIRAGE_PPO_Simulator_Earlier_Reference.ipynb` | Earlier synthetic PPO simulator notebook | Earlier reference configuration, not PPO v2 |
| `scripts/ppo_simulator_earlier_reference.py` | Python export of the earlier PPO notebook | Does not generate the separately recorded v2 metrics |
| `results/experiment_logs/ppo_v2_console_output_2026-12-10.log` | Preserved log of the 131,072-timestep, 500-evaluation-episode v2 run | Evidence of recorded run output; not executable source |
| `results/tables/p1_cross_campaign_metrics.csv` | Recorded P1 fold-level metrics | Summary output |
| `results/tables/ppo_v2_policy_comparison.csv` | Recorded PPO v2 policy comparison | Summary output |
| `results/tables/research_comparison.csv` | Consolidated research comparison | Literature summary; not a benchmark run |

Additional CSVs in `results/tables/` record the missing-telemetry, P2, V4, and P3 summaries transcribed from the experiment record. They are explicitly marked as summaries rather than raw per-node or per-path exports.

## What is still missing

- The exact PPO v2 Python/Colab source that generated the 131,072-timestep and 500-episode results.
- Full raw P2 resource-path output tables and all candidate-level event/path records.
- Full V4 source-target pair lists and per-pair counterfactual outputs.
- Full P3 per-process prediction/decision outputs.
- Per-node P1 scores/predictions and model artefacts, where appropriate for release.
- Original experiment plots and figure files.
- A historical package lockfile or exact dependency-version manifest.
- Complete run manifests for every experiment, including per-seed details and all thresholds.

## Important distinction for the PPO files

The included PPO notebook and Python export are an earlier reference implementation with 30,000 timesteps, one `DummyVecEnv` environment, a 40-step horizon, and five narrated evaluation cases. They are **not** the source code for the later v2 result table.

The separate v2 console log records 131,072 timesteps, eight parallel environments, a 45-step horizon, and 500 policy/scenario evaluation episodes. Do not claim the earlier PPO code reproduces the v2 figures.

## Validation performed during repository preparation

- The recovered THEIA_E3 Python file passed Python syntax compilation.
- The recovered earlier PPO Python file passed Python syntax compilation.
- Both recovered notebooks passed JSON parsing / notebook-structure checks.
- These checks do not prove that the notebooks complete successfully against the remote dataset or that all historical numbers can be regenerated.

## Recovery and release checklist

- [x] Add the original THEIA_E3 Colab notebook.
- [x] Add the recovered THEIA_E3 Python export.
- [x] Add the earlier PPO reference notebook and Python export.
- [x] Add the saved PPO v2 console log.
- [x] Add the recorded P1 and PPO v2 comparison CSV files.
- [x] Add summary CSVs for missing telemetry, P2, V4, and P3.
- [ ] Recover the exact PPO v2 generating source or rerun and document a new v2 implementation.
- [ ] Recover the complete P2/V4/P3 raw output files and original plots.
- [ ] Capture exact package versions, Python version, runtime/hardware, and seeds.
- [ ] Test the THEIA_E3 notebook end-to-end in a clean Colab runtime.
- [ ] Reconcile the missing training dates and benchmark sampling protocol.
- [ ] Remove credentials, personal paths, tokens, and private information from all additional files before upload.

## Why source recovery matters

A results table is not sufficient for full reproducibility. Readers need the executable code, dataset revision, preprocessing, labels, split, random seeds, model configuration, package versions, and corresponding output files. This branch makes the currently recovered artefacts available and labels missing materials explicitly; it does not claim complete reproducibility.

## Data handling

Raw THEIA_E3 dataset files are not included. The notebook downloads the pinned dataset snapshot from the documented PIDSMaker dataset repository. Users must comply with the original dataset terms and must not commit access tokens, private logs, or unrelated personal data.
