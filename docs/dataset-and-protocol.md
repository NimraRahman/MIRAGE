# Dataset and experimental protocol

## 1. Dataset source

For my real-data experiments, I use the preprocessed **THEIA_E3** dataset from the PIDSMaker Hugging Face dataset collection:

- Dataset: https://huggingface.co/datasets/pidsmaker/datasets
- PIDSMaker framework: https://github.com/ubc-provenance/PIDSMaker

The published dataset catalogue reports 44.4 million events and approximately 0.71 GB for THEIA_E3. I do not store the raw dataset in this repository; my Colab notebook retrieves it at runtime.

## 2. Entity classes and graph mapping

I work with three main node types: process/subject, file and network-flow/netflow objects. My pipeline uses event `src_index_id` and `dst_index_id` values as graph endpoints. I first map ground-truth UUIDs to the graph's node index IDs; I do not compare UUIDs directly with endpoint IDs.

## 3. Reported sample sizes

| Partition | Recorded period / campaign | Events processed | Nodes |
|---|---|---:|---:|
| Benign training | 3–5 April 2018 | 240,000 | 54,263 |
| Benign validation | 9 April 2018 | 120,000 | 16,429 |
| Benign test | 13 April 2018 | 120,000 | 31,673 |
| Browser Extension | 12 April 2018 | 259,680 | 35,281 |
| Firefox Backdoor | 10 April 2018 | 223,029 | 12,903 |

These figures describe the sampled run preserved in my project outputs, not the total size of the THEIA_E3 release.

## 4. Split discrepancy

The published ORTHRUS protocol identifies 2–8 April 2018 as its benign training period. My current extraction reported zero available events for 2, 6, 7 and 8 April and sampled benign training events only from 3–5 April.

For that reason, I do not describe my current sampled split as an exact reproduction of the full published ORTHRUS split. I need to resolve this discrepancy before claiming benchmark equivalence.

## 5. Ground truth and labels

My saved protocol uses ORTHRUS node-level ground-truth identifiers for the two selected attack campaigns. These node-level labels do not provide complete ground-truth annotations for every causal edge or path. I do not assume that a node absent from the supplied ground-truth list is benign.

For P1, I evaluate sampled attack-window graph nodes and measure the benign-process false-positive rate separately using a benign test sample. These denominators differ from a conventional full test-population confusion matrix.

## 6. Missing telemetry

For the event-deletion experiment, I use missingness levels of 0%, 15%, 30%, 50% and 70%. In the saved protocol, I ran the 0% baseline once and non-zero settings three times per fold. This limits the repeated-run stability analysis and the confidence intervals I can report.

Random event deletion is not a substitute for modelling temporal, event-type-dependent, correlated, or adversarial telemetry loss.

## 7. PPO data

My PPO v2 track is synthetic and does not use THEIA_E3 data. Its recorded evaluation includes five policies and five scenarios, with 20 evaluation episodes per policy/scenario. I could not recover the Python source that generated the PPO v2 results; I have only the run log and result table. The earlier reference code is not a replacement for that missing source.
