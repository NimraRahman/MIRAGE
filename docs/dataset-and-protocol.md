# Dataset and experimental protocol

## 1. Dataset source

The real-data track uses the preprocessed **THEIA_E3** dataset from the PIDSMaker Hugging Face dataset collection:

- Dataset: https://huggingface.co/datasets/pidsmaker/datasets
- PIDSMaker framework: https://github.com/ubc-provenance/PIDSMaker

The published dataset catalogue reports 44.4 million events and approximately 0.71 GB for THEIA_E3. The raw dataset is not stored in this repository; the Colab notebook retrieves it at runtime.

## 2. Entity classes and graph mapping

The main node types are process/subject, file and network-flow/netflow objects. The pipeline uses event `src_index_id` and `dst_index_id` values as graph endpoints. Ground-truth UUIDs must first be mapped to the graph's node index IDs; UUIDs must not be compared directly with endpoint IDs.

## 3. Reported sample sizes

| Partition | Recorded period / campaign | Events processed | Nodes |
|---|---|---:|---:|
| Benign training | 3–5 April 2018 | 240,000 | 54,263 |
| Benign validation | 9 April 2018 | 120,000 | 16,429 |
| Benign test | 13 April 2018 | 120,000 | 31,673 |
| Browser Extension | 12 April 2018 | 259,680 | 35,281 |
| Firefox Backdoor | 10 April 2018 | 223,029 | 12,903 |

These values describe the sampled run recorded in the project outputs, not the total size of the THEIA_E3 release.

## 4. Split discrepancy

The published ORTHRUS protocol identifies 2–8 April 2018 as its benign training period. The current MIRAGE extraction reported zero available events for 2, 6, 7 and 8 April and sampled benign training events only from 3–5 April.

Therefore, MIRAGE's current sampled split is not an exact reproduction of the full published ORTHRUS split. This discrepancy must be resolved before claiming benchmark equivalence.

## 5. Ground truth and labels

The saved protocol uses ORTHRUS node-level ground-truth identifiers for the two selected attack campaigns. Node-level labels do not provide a complete ground-truth annotation for every causal edge or every path. A node absent from the supplied ground-truth list is not necessarily benign.

The P1 evaluation population is sampled attack-window graph nodes, while the benign-process false-positive rate is measured separately using a benign test sample. These denominators differ from a conventional full test-population confusion matrix.

## 6. Missing telemetry

The event-deletion experiment uses missingness levels 0%, 15%, 30%, 50% and 70%. The saved protocol ran the 0% baseline once and non-zero settings three times per fold. Confidence intervals and repeated-run stability are therefore limited.

Random event deletion is not a substitute for modelling temporal, event-type-dependent, correlated, or adversarial telemetry loss.

## 7. PPO data

The PPO v2 track is synthetic and has no THEIA_E3 data input. Its recorded evaluation includes five policies and five scenarios, with 20 evaluation episodes per policy/scenario. The PPO v2 generating Python source was not recovered; only its run log and result table are available. The earlier reference code is not a replacement for that missing source.
