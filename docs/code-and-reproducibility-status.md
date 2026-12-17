# Code and reproducibility status

## What is currently in this GitHub repository

The original public repository contained:

- `README.md`
- `LICENSE`

The documentation branch adds project summaries and experiment descriptions.

## What is not yet included

The connected repository did not contain the original executable materials. The following still need to be recovered from the original Google Colab and Google Drive experiment folders:

- full THEIA_E3 Colab notebook;
- full THEIA_E3 Python source (if maintained separately);
- full PPO v2 notebook/source that generated the reported v2 results;
- exact dependency versions and environment manifest;
- configuration files, random seeds, and dataset revision;
- per-node prediction files and model artefacts, where suitable for release;
- P2 candidate/path output tables;
- complete V4 candidate-pair and counterfactual output tables;
- P3 evaluation output tables;
- original PPO v2 console log and policy comparison file;
- generated result plots.

Do not upload replacement code and claim that it generated historical results unless it has actually been rerun and verified.

## Recovery checklist

- [ ] Export the original THEIA_E3 Colab notebook as `.ipynb`.
- [ ] Export the notebook as `.py` if useful.
- [ ] Export the original PPO v2 Colab notebook.
- [ ] Recover the PPO v2 source matching the recorded v2 metrics.
- [ ] Download the actual CSV files from the run output folders.
- [ ] Export the original PNG/PDF plots.
- [ ] Save Python, PyTorch, scikit-learn, pandas, NumPy, NetworkX, Gymnasium, and Stable-Baselines3 versions as applicable.
- [ ] Save the Hugging Face dataset repository and exact revision.
- [ ] Save random seeds and sampling parameters.
- [ ] Remove credentials, personal paths, access tokens, and private information.
- [ ] Test notebook execution in a clean Colab runtime where feasible.
- [ ] Update documentation to distinguish fully reproduced results from historical summary values.

## Why source recovery matters

A results table is not sufficient for reproducibility. A reader needs the actual code, dataset revision, preprocessing, labels, split, random seeds, model configuration, and output files. This repository must not claim that all experiments can be reproduced until those materials are present.

## Recommended file layout after recovery

```text
MIRAGE/
├── README.md
├── LICENSE
├── CITATION.cff
├── .gitignore
├── notebooks/
│   ├── MIRAGE_THEIA_E3.ipynb
│   └── MIRAGE_PPO_v2.ipynb
├── src/
│   ├── theia_e3_pipeline.py
│   └── ppo_simulator.py
├── requirements/
│   ├── theia_requirements.txt
│   └── ppo_requirements.txt
├── results/
│   ├── tables/
│   ├── figures/
│   └── experiment_logs/
├── docs/
└── references/
```

Raw dataset files should not be added unless redistribution terms have been checked. A download/preparation script and dataset citation are preferable.
