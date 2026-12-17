# MIRAGE results directory

This folder contains compact, machine-readable summaries of the recorded MIRAGE experiments.

## Tables

- `p1_cross_campaign_metrics.csv`: both cross-campaign folds and both Random Forest feature configurations.
- `missing_telemetry_ap_summary.csv`: Average Precision under random event-deletion levels.
- `p2_source_selection_summary.csv`: labelled-source precision at K=10/25/50 and recorded deduplicated path counts by fold.
- `v4_static_counterfactual_summary.csv`: two headline sampled-reachability examples from V4.
- `p3_safety_summary.csv`: benign false-action, malicious capture and abstention figures.
- `ppo_v2_policy_comparison.csv`: all five policy rows from the recorded synthetic PPO v2 comparison.
- `research_comparison.csv`: one complete MIRAGE row, followed by separate rows for published research.

These CSVs are summary tables, not raw event data, complete path labels, or full per-node prediction exports. The P2 labelled-source precision is not path-level precision. V4 is static graph analysis, not real containment. PPO metrics come from a synthetic simulator.

## Figures

The SVG charts are generated from these summary tables and are labelled as summary-derived. They are not claimed to be the original plots produced by the Colab runtime. The original notebook outputs remain embedded in the notebooks.

## Experiment logs

`experiment_logs/ppo_v2_console_output_2026-12-10.log` preserves the recorded PPO v2 training/evaluation log. The exact source code that generated that later v2 table was not recovered; see `docs/code-and-reproducibility-status.md`.
