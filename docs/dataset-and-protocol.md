# Dataset and experimental protocol

## Dataset source

The main empirical work uses the **THEIA_E3** provenance dataset from the DARPA Transparent Computing program, accessed using the PIDSMaker preprocessed dataset release.

Useful links:

- [PIDSMaker project](https://github.com/ubc-provenance/PIDSMaker)
- [PIDSMaker dataset guide](https://ubc-provenance.github.io/PIDSMaker/guide/datasets/)
- [DARPA Transparent Computing](https://github.com/darpa-i2o/Transparent-Computing)

The PIDSMaker documentation reports the preprocessed THEIA_E3 dataset at approximately 1.26 million nodes and 44.4 million events. This describes the broader published dataset, not the number of records used in the current MIRAGE sample.

## Entity types

| Type | Description |
|---|---|
| Subject | Process or other subject entity |
| File | File-system object |
| Netflow | Network-flow object |

The event schema used by the extraction includes event IDs, operation names, timestamps, and source/destination index IDs and node types.

## Attack campaigns

| Campaign | Date in current experiment | Events processed |
|---|---|---:|
| Browser Extension | 12 April 2018 | 259,680 |
| Firefox Backdoor | 10 April 2018 | 223,029 |

The labels were mapped from ORTHRUS ground-truth metadata. The run record states that 61 Browser Extension and 58 Firefox Backdoor labelled index IDs were mapped. The process-level positive counts in the attack graphs were reported separately in the pipeline; do not assume index-ID counts and process counts are interchangeable.

## Benign sampling

| Partition | Date | Sampled events |
|---|---|---:|
| Training | 3 April 2018 | 80,000 |
| Training | 4 April 2018 | 80,000 |
| Training | 5 April 2018 | 80,000 |
| Validation | 9 April 2018 | 120,000 |
| Test | 13 April 2018 | 120,000 |

## Important protocol discrepancy

The current extraction returned zero events for 2, 6, 7, and 8 April. The ORTHRUS paper's THEIA_E3 protocol lists training dates 2–8 April, validation on 9 April, and test dates 10, 12, and 13 April.

Therefore:

- the current MIRAGE extraction is not an exact reproduction of the ORTHRUS split;
- the current results use sampled benign data;
- cross-paper comparisons must be described as contextual, not as a direct leaderboard comparison;
- this limitation should remain visible until the original data extraction is reconciled.

## Ground truth

The current pipeline used ORTHRUS labels. Ground-truth coverage is incomplete. A process that is not listed as malicious must be described as **unlabelled** unless an independent benign label is available. The data guide and PIDSMaker framework also support other labelling sources, including REAPR and ThreaTrace, depending on dataset and version.

## Data redistribution

This repository does not contain the raw dataset. Download the dataset from its official or documented source and comply with its original terms. Do not redistribute raw records or derived datasets without checking their applicable terms.
