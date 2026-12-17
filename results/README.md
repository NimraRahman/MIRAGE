# Results and visualisations

## Recorded tabular outputs

- `tables/p1_cross_campaign_metrics.csv` — recorded P1 fold-level attribution metrics.
- `tables/ppo_v2_policy_comparison.csv` — recorded PPO v2 comparison across five policies.
- `tables/research_comparison.csv` — consolidated research comparison with one row for MIRAGE.
- `tables/missing_telemetry_ap_summary.csv` — summary of AP across event-deletion conditions.
- `tables/p2_source_selection_summary.csv` — P2 source-label precision and path-record summary.
- `tables/v4_static_counterfactual_summary.csv` — V4 candidate-level static graph-removal summary.
- `tables/p3_safety_summary.csv` — P3 clean and missing-telemetry safety-gate summary.

The P1 and PPO v2 CSVs are recovered recorded outputs. The missing-telemetry, P2, V4, and P3 summary CSVs are curated from the experiment record and are **not** substitutes for the full original raw per-node/per-path/per-pair outputs.

## Experiment log

- `experiment_logs/ppo_v2_console_output_2026-12-10.log` — saved console output for the v2 synthetic PPO run.

## Figures

The SVG files under `figures/` are newly generated summary visualisations from the recorded values:

- `p1_mean_metrics.svg`
- `missing_telemetry_ap.svg`
- `p2_source_selection_precision.svg`
- `p3_safety_tradeoff.svg`
- `v4_static_disconnection.svg`

These are not claimed to be the original notebook plots. Original run-generated plots and full detailed result files were not located during this repository preparation.

Do not commit secrets, local credentials, raw datasets, or personal information.
