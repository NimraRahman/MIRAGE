# MIRAGE Reproducibility Audit

## Research tracks and questions

MIRAGE contains distinct tracks:
- **Real-data provenance:** cross-campaign process attribution, missing-telemetry stress testing, resource-mediated path investigation, static graph counterfactual analysis and intervention-safety policies on THEIA_E3.
- **Synthetic PPO:** adaptive cyber-deception policy exploration in an in-memory Gymnasium simulator.

These tracks have different datasets, outcomes and validity boundaries. They are not one end-to-end experiment.

## Existing evidence

The repository includes methodology, dataset/protocol, results and limitation documents; separate requirements files for THEIA and PPO; two cross-campaign P1 directions comparing aggregate-feature and graph-context Random Forest models; missing-telemetry results at 0%, 15%, 30%, 50% and 70% random event deletion; P2 source-ranking and resource-mediated path-record analysis; V4 static reachability analysis; P3 no-supervisor, heuristic and strict-supervisor comparisons; and a recorded PPO v2 configuration/evaluation summary.

## Existing baselines

- P1 compares aggregate-feature Random Forest with engineered graph-context Random Forest. The graph-context model is not a GNN.
- P3 compares no-supervisor, heuristic-gate and strict-supervisor policies.
- PPO summaries compare no-defense, random, static-deception, rule-based and PPO policies.

P1 AP, P2 labelled-source precision, V4 graph disruption, P3 intervention rates and PPO simulator outcomes must remain separate.

## Current reproducibility gaps

1. **Limited repeats:** the documented 0%-missing P1 baseline was run once. Non-zero random-deletion settings were repeated three times per fold. This is not a broad seed-level study.
2. **Uncertainty intervals:** P1 does not document a full independent-seed uncertainty analysis.
3. **Data extraction discrepancy:** benign training extraction uses 3–5 April 2018 because the extraction reported no events on several dates included in the published ORTHRUS period. Resolve this before direct benchmark-comparability claims.
4. **Partial ground truth:** labels are node-level and do not provide full causal-edge or path truth.
5. **P2 validity:** source-label overlap is not path-level precision, edge-level recall or causal-path correctness.
6. **V4 validity:** static analysis does not enforce timestamp ordering on alternative paths. Structural disconnection is not real-world attack prevention.
7. **PPO source gap:** exact Python source for the recorded PPO v2 131,072-timestep / 500-evaluation result was not recovered. Earlier reference code is not an exact reproduction.
8. **PPO safety:** the recorded PPO v2 benign evaluation has 100% benign false termination.
9. **Environment:** requirements files specify compatible ranges, not historical lockfiles.

## Required next checks

### P1 attribution
Resolve the extraction discrepancy; preserve dataset revision, campaign files, mapping tables, temporal boundaries and hashes; run repeated model seeds in both directions; report per-seed metrics and defensible confidence intervals; add calibration, risk–coverage and alert burden; match data, labels, tuning and features across baselines.

### Telemetry robustness
Extend random deletion with burst/temporal outages, event-type/source suppression, reordering, duplicate/replay records, tampered attributes, adaptive suppression and mixed faults. Report performance degradation and false-alert burden by severity.

### P2 path investigation
Add timestamp-respecting paths; obtain defensible edge/path labels or retain partial-ground-truth wording; compare temporal-path and graph-search baselines under the same source budget; report source selection, path completeness and edge validity separately.

### V4 counterfactual validity
Use temporal reachability; compare node removal with random and degree-matched removal; measure benign dependency disruption as well as malicious-path disruption; keep offline graph changes distinct from live containment.

### P3 and PPO safety
Define tolerated benign intervention risk before threshold selection. Report capture/false-action and risk–coverage curves. Evaluate across independent training and scenario seeds and diverse benign workloads. Recover the PPO v2 generating source or rerun from a versioned script. Treat benign false termination as a blocking failure until corrected and re-evaluated.

## Run manifest

Record commit, experiment track, dataset revision and file hashes, extraction dates, train/validation/test definitions, label source, feature availability, model/threshold configuration, all model/environment/evaluation seeds, repetition unit, output hashes, package versions and hardware.

## Reproduction status

**Documented:** empirical protocol, cross-campaign directions, baseline definitions, sample populations, limited random-loss repetitions, safety-policy results, separate PPO track and key limitations.

**Not established:** broad independent-seed stability, P1 confidence intervals, adaptive-fault robustness, path-level causal correctness and exact reproducibility of the reported PPO v2 result.

See [methodology](methodology.md), [dataset and protocol](dataset-and-protocol.md), [results](results.md) and [limitations and future work](limitations-and-future-work.md).
