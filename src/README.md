# Source code layout

The recovered Python entry points are currently kept in the `scripts/` directory:

- [`theia_e3_pipeline.py`](../scripts/theia_e3_pipeline.py) — main offline THEIA_E3 provenance pipeline.
- [`ppo_simulator_earlier_reference.py`](../scripts/ppo_simulator_earlier_reference.py) — earlier synthetic PPO reference implementation.

This `src/` directory is reserved for a future reusable Python package if the project is modularised. It does not currently contain the executable entry points.

**Important:** the earlier PPO reference source does not reproduce the separate PPO v2 summary results. The exact v2 generating source remains missing.
