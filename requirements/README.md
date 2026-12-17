# Python dependencies

Two unpinned dependency lists are provided:

- [`theia_requirements.txt`](theia_requirements.txt) — dependencies imported/installed by the THEIA_E3 pipeline.
- [`ppo_requirements.txt`](ppo_requirements.txt) — dependencies for the earlier Gymnasium/Stable-Baselines3 PPO reference.

These are package-name lists, not a captured historical lockfile. The notebooks/scripts install some dependencies directly, and no claim is made that current package releases reproduce the historical environment exactly.

For reproducible publication, record the Python version, package versions, Colab runtime, CUDA/GPU details if relevant, dataset revision, random seeds, configuration, and all sampling/threshold parameters.
