# MIRAGE results

I use this folder to keep compact, machine-readable summaries of the recorded MIRAGE experiments.

## Tables

- `p1_cross_campaign_metrics.csv`: both cross-campaign folds and both Random Forest feature configurations.
- `missing_telemetry_ap_summary.csv`: Average Precision under random event-deletion levels.
- `p2_source_selection_summary.csv`: labelled-source precision at K=10/25/50 and recorded deduplicated path counts by fold.
- `v4_static_counterfactual_summary.csv`: two headline sampled-reachability examples from V4.
- `p3_safety_summary.csv`: benign false-action, malicious capture and abstention figures.
- `ppo_v2_policy_comparison.csv`: all five policy rows from my recorded synthetic PPO v2 comparison.
- `research_comparison.csv`: one complete MIRAGE row, followed by separate rows for published research.

These CSVs are summary tables, not raw event data, complete path labels or full per-node prediction exports. My P2 labelled-source precision is not path-level precision. V4 is static graph analysis, not real containment. My PPO metrics come from a synthetic simulator.

## Figures

I generated the SVG charts from these summary tables and labelled them as summary-derived. I do not claim they are the original plots produced by the Colab runtime. The original notebook outputs remain embedded in the notebooks.

## Experiment logs

I preserved `experiment_logs/ppo_v2_console_output_2026-12-10.log` as the recorded PPO v2 training/evaluation log. I could not recover the exact source code that generated the later v2 table; see `docs/code-and-reproducibility-status.md`.
