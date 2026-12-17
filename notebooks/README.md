# Notebooks

## Recovered notebooks

- [`MIRAGE_THEIA_E3_Complete_Pipeline.ipynb`](MIRAGE_THEIA_E3_Complete_Pipeline.ipynb) — main Colab-first empirical notebook. It contains the THEIA_E3 data preparation, Random Forest attribution, missing-telemetry experiments, resource-mediated P2, static V4 counterfactual graph analysis, and P3 safety evaluation. It is a single main code cell and installs its dependencies.
- [`MIRAGE_PPO_Simulator_Earlier_Reference.ipynb`](MIRAGE_PPO_Simulator_Earlier_Reference.ipynb) — earlier synthetic Gymnasium/Stable-Baselines3 PPO reference implementation.

## PPO v2 distinction

The earlier PPO notebook is **not** the exact implementation that generated the saved PPO v2 131,072-timestep / 500-episode result. The v2 console output and policy-comparison CSV are preserved under `../results/`, but its exact generating source has not been recovered.

## Running

Open the relevant `.ipynb` file in Google Colab and run the cells from top to bottom. The THEIA_E3 notebook downloads the pinned dataset snapshot and can require substantial RAM, disk space, and network access. A syntax/JSON check during repository preparation is not an end-to-end execution test.

See [code and reproducibility status](../docs/code-and-reproducibility-status.md) for missing artefacts and limitations.
