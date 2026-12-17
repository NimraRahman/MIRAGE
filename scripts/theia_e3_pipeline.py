# =============================================================================
# MIRAGE — COMPLETE CORRECTED RESEARCH PIPELINE
# =============================================================================
#
# TITLE:
# Towards Trustworthy Provenance-Guided Cyber Defence:
# Causal Attack Attribution, Uncertainty-Aware Intervention and
# Safety-Constrained Defensive Decisions
#
# DATASET:
# PIDSMaker THEIA_E3 — real Linux provenance records.
#
# THREE RESEARCH QUESTIONS:
#
# P1: Does graph context improve attack attribution under missing telemetry?
#
# P2: Can temporal provenance relationships guide better intervention
#     candidates than threat scores or node degree alone?
#
# P3: Can a separate safety supervisor reduce inappropriate interventions
#     while retaining useful detection of known malicious processes?
#
# CRITICAL DATA IDENTIFIER RULE:
#
#   event_table.src_index_id  -> graph source node ID
#   event_table.dst_index_id  -> graph destination node ID
#
#   node_table.index_id       -> graph node ID
#   node_table.node_uuid      -> ground-truth UUID
#
# Ground-truth UUIDs MUST first be translated to index_id values.
# This is how PIDSMaker itself handles provenance graph endpoints.
#
# SCIENTIFIC LIMITATIONS:
# - Ground truth is node-level, not complete edge-level causal truth.
# - Unlabelled nodes in attack windows are treated as negatives for
#   the benchmark metrics. This may introduce label noise.
# - Missing telemetry is simulated by event deletion.
# - Graph interventions are offline graph simulations.
# - No real Linux process is terminated or contained.
# - The safety supervisor is a deterministic rule layer, not formally
#   verified and not fully independent of the threat model.
# - Only two THEIA_E3 attack campaigns are evaluated.
# =============================================================================


# =============================================================================
# 0. INSTALL PACKAGES
# =============================================================================

import os
import sys
import subprocess
import warnings

warnings.filterwarnings("ignore")

packages = [
    "duckdb",
    "huggingface_hub",
    "pyarrow",
    "pandas",
    "numpy",
    "scikit-learn",
    "matplotlib",
    "networkx",
    "requests",
    "joblib",
]

print("=" * 90)
print("STEP 0 — INSTALLING LIBRARIES")
print("=" * 90)

subprocess.check_call(
    [sys.executable, "-m", "pip", "install", "-q"] + packages
)


# =============================================================================
# 1. IMPORTS AND CONFIGURATION
# =============================================================================

import json
import csv
import io
import math
import random
import shutil
import joblib

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from collections import defaultdict

import requests
import duckdb
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import networkx as nx

from huggingface_hub import HfApi, snapshot_download

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    average_precision_score,
    roc_auc_score,
    f1_score,
    balanced_accuracy_score,
)

from IPython.display import display, Markdown

SEED = 42

random.seed(SEED)
np.random.seed(SEED)

DATASET_REPO = "pidsmaker/datasets"
DATABASE = "theia_e3"
# Pin the exact PIDSMaker dataset snapshot recorded for this experiment.
PINNED_DATASET_REVISION = os.environ.get(
    "MIRAGE_DATASET_REVISION",
    "aef861959a3351f9f5743ef96e4f49ba6c17b028",
)
DATASET_REVISION = PINNED_DATASET_REVISION

DATA_ROOT = "/content/mirage_provenance_data"
DATASET_DIR = os.path.join(DATA_ROOT, DATABASE)

RESULTS_DIR = "/content/MIRAGE_CAUSAL_SAFE_ACTION_RESULTS"

DUCKDB_TEMP = "/content/mirage_duckdb_temp"

os.makedirs(DATA_ROOT, exist_ok=True)
os.makedirs(RESULTS_DIR, exist_ok=True)
os.makedirs(DUCKDB_TEMP, exist_ok=True)

TIMEZONE = ZoneInfo("US/Eastern")

# Sample sizes.
#
# Attack windows are small enough to load in full.
# Benign days are sampled to control Colab RAM and CPU use.

MAX_EVENTS_PER_ATTACK = None

MAX_EVENTS_PER_BENIGN_DAY = 80_000
MAX_EVENTS_PER_EVALUATION_DAY = 120_000

MISSING_EVENT_RATES = [
    0.00,
    0.15,
    0.30,
    0.50,
    0.70,
]

MISSING_EVENT_REPEATS = 3

# Model configuration.
RF_TREES = 160
RF_MAX_DEPTH = 14
RF_MIN_SAMPLES_LEAF = 2

MAX_BENIGN_TRAIN_NODES = 15_000

# Calibrate threshold from the 99th percentile of benign validation scores.
VALIDATION_QUANTILE = 0.99

# Safety experiment.
MAX_TREE_DISAGREEMENT = 0.15
TELEMETRY_QUALITY_REQUIREMENT = 0.90

MAX_SUSPICIOUS_SOURCES = 25

print("Dataset:", DATABASE)
print("Timezone:", TIMEZONE)
print("Results:", RESULTS_DIR)


# =============================================================================
# 2. DOWNLOAD OR REUSE THE DATASET
# =============================================================================

print("\n" + "=" * 90)
print("STEP 1 — DATASET")
print("=" * 90)

manifest_path = os.path.join(
    DATASET_DIR,
    "manifest.json"
)

if not os.path.exists(manifest_path):

    print("Downloading THEIA_E3...")

    DATASET_REVISION = PINNED_DATASET_REVISION

    snapshot_download(
        repo_id=DATASET_REPO,
        repo_type="dataset",
        revision=DATASET_REVISION,
        allow_patterns=["theia_e3/*"],
        local_dir=DATA_ROOT,
    )

else:

    print("Reusing existing THEIA_E3 download.")

    DATASET_REVISION = PINNED_DATASET_REVISION

if not os.path.isfile(manifest_path):
    raise FileNotFoundError(
        "THEIA_E3 manifest was not found after download."
    )

with open(manifest_path, "r") as f:
    manifest = json.load(f)

available_tables = set(manifest["tables"].keys())

required_tables = {
    "event_table",
    "subject_node_table",
    "file_node_table",
    "netflow_node_table",
}

if not required_tables.issubset(available_tables):
    raise RuntimeError(
        "Required provenance tables missing: "
        + str(required_tables - available_tables)
    )

print("Database:", manifest.get("database"))
print("Tables:", sorted(available_tables))
print("Dataset revision:", DATASET_REVISION)


# =============================================================================
# 3. OPEN PARQUET TABLES
# =============================================================================

print("\n" + "=" * 90)
print("STEP 2 — OPENING PROVENANCE TABLES")
print("=" * 90)

con = duckdb.connect(
    database=":memory:",
    config={
        "threads": 4,
        "memory_limit": "6GB",
        "temp_directory": DUCKDB_TEMP,
        "preserve_insertion_order": True,
    }
)

def quote_sql_string(value):
    return "'" + str(value).replace("'", "''") + "'"

def quote_identifier(value):
    return '"' + str(value).replace('"', '""') + '"'

for table_name, info in manifest["tables"].items():

    paths = [
        os.path.join(
            DATASET_DIR,
            table_name,
            filename
        )
        for filename in info.get("files", [])
    ]

    paths = [
        p for p in paths
        if os.path.isfile(p)
    ]

    if not paths:
        continue

    file_list = (
        "["
        + ", ".join(
            quote_sql_string(p)
            for p in paths
        )
        + "]"
    )

    con.execute(
        f"""
        CREATE OR REPLACE VIEW {quote_identifier(table_name)}
        AS SELECT * FROM read_parquet({file_list})
        """
    )

    print(f"Opened {table_name}: {len(paths)} file(s)")

event_columns = {
    row[1]
    for row in con.execute(
        "PRAGMA table_info('event_table')"
    ).fetchall()
}

print("\nEvent table columns:")
print(sorted(event_columns))

required_event_fields = {
    "src_index_id",
    "dst_index_id",
    "event_uuid",
    "operation",
    "timestamp_rec",
}

if not required_event_fields.issubset(event_columns):
    raise RuntimeError(
        "Expected src_index_id/dst_index_id fields are missing. "
        "Found: " + str(sorted(event_columns))
    )

print("Correct graph endpoint fields found.")


# =============================================================================
# 4. DEFINE OFFICIAL ATTACK WINDOWS AND DATA SPLITS
# =============================================================================

print("\n" + "=" * 90)
print("STEP 3 — DATA SPLITS")
print("=" * 90)

# THEIA_E3 published configuration:
#
# Training: April 2–8
# Validation: April 9
# Testing: April 10, April 12, April 13
#
# The user's actual pre-flight counts found event data only on April 3,
# April 4 and April 5 among the selected training days. The code will
# dynamically skip dates containing no events and will report them.

TRAIN_DATES = [
    "2018-04-02",
    "2018-04-03",
    "2018-04-04",
    "2018-04-05",
    "2018-04-06",
    "2018-04-07",
    "2018-04-08",
]

VALIDATION_DATE = "2018-04-09"
BENIGN_TEST_DATE = "2018-04-13"

ATTACK_WINDOWS = {

    "attack_browser_extension": {
        "date": "2018-04-12",
        "start": "12:40:00",
        "end": "13:30:00",
        "ground_truth": "browser_extension",
    },

    "attack_firefox_backdoor": {
        "date": "2018-04-10",
        "start": "14:30:00",
        "end": "15:00:00",
        "ground_truth": "firefox_backdoor",
    },
}

def to_epoch_ns(date_text, time_text):

    dt = datetime.strptime(
        f"{date_text} {time_text}",
        "%Y-%m-%d %H:%M:%S"
    ).replace(tzinfo=TIMEZONE)

    return int(dt.timestamp() * 1_000_000_000)

def full_day_bounds(date_text):

    start_dt = datetime.strptime(
        date_text,
        "%Y-%m-%d"
    ).replace(tzinfo=TIMEZONE)

    end_dt = start_dt + timedelta(days=1)

    start_ns = int(start_dt.timestamp() * 1_000_000_000)
    end_ns = int(end_dt.timestamp() * 1_000_000_000)

    return start_ns, end_ns

def attack_bounds(config):

    return (
        to_epoch_ns(config["date"], config["start"]),
        to_epoch_ns(config["date"], config["end"]),
    )


# =============================================================================
# 5. PRE-FLIGHT DATE COUNTS
# =============================================================================

print("\n" + "=" * 90)
print("STEP 4 — VERIFYING EVENT COUNTS")
print("=" * 90)

def count_events(start_ns, end_ns):

    query = f"""
        SELECT COUNT(*)
        FROM event_table
        WHERE timestamp_rec >= {start_ns}
          AND timestamp_rec < {end_ns}
    """

    return int(con.execute(query).fetchone()[0])

DATE_COUNTS = {}

print("\nBenign training dates:")

for date_text in TRAIN_DATES:

    start_ns, end_ns = full_day_bounds(date_text)

    count = count_events(start_ns, end_ns)

    DATE_COUNTS[date_text] = count

    print(f"{date_text}: {count:,} events")

USABLE_TRAIN_DATES = [
    d for d in TRAIN_DATES
    if DATE_COUNTS[d] > 0
]

EMPTY_TRAIN_DATES = [
    d for d in TRAIN_DATES
    if DATE_COUNTS[d] == 0
]

print("\nSkipped dates with zero records:")
print(EMPTY_TRAIN_DATES)

if len(USABLE_TRAIN_DATES) < 2:
    raise RuntimeError(
        "Fewer than two benign training days contain events."
    )

print("\nValidation:")

v_start, v_end = full_day_bounds(VALIDATION_DATE)
VALIDATION_COUNT = count_events(v_start, v_end)

print(f"{VALIDATION_DATE}: {VALIDATION_COUNT:,}")

if VALIDATION_COUNT == 0:
    raise RuntimeError(
        "Validation day has no events. Check timestamp units/timezone."
    )

print("\nBenign test:")

bt_start, bt_end = full_day_bounds(BENIGN_TEST_DATE)
BENIGN_TEST_COUNT = count_events(bt_start, bt_end)

print(f"{BENIGN_TEST_DATE}: {BENIGN_TEST_COUNT:,}")

if BENIGN_TEST_COUNT == 0:
    raise RuntimeError("Benign test day contains no events.")

print("\nAttack windows:")

for name, config in ATTACK_WINDOWS.items():

    start_ns, end_ns = attack_bounds(config)

    count = count_events(start_ns, end_ns)

    print(f"{name}: {count:,}")

    if count == 0:
        raise RuntimeError(
            f"No events in attack window {name}."
        )


# =============================================================================
# 6. READ EVENTS — IMPORTANT IDENTIFIER CORRECTION
# =============================================================================

print("\n" + "=" * 90)
print("STEP 5 — READING EVENTS USING INDEX IDs")
print("=" * 90)

def load_events(
    name,
    start_ns,
    end_ns,
    max_events=None,
):

    total = count_events(start_ns, end_ns)

    if total == 0:
        raise RuntimeError(f"No events for {name}.")

    # CORRECT:
    # The endpoints of the provenance graph are src_index_id/dst_index_id.
    #
    # We rename these columns to src_node/dst_node for the rest of the
    # notebook, but their values are INDEX IDS, not UUIDs.

    limit_sql = (
        ""
        if max_events is None
        else f"LIMIT {int(max_events)}"
    )

    order_sql = (
        ""
        if max_events is None
        else "ORDER BY md5(CAST(event_uuid AS VARCHAR))"
    )

    query = f"""
        SELECT
            CAST(src_index_id AS VARCHAR) AS src_node,
            CAST(dst_index_id AS VARCHAR) AS dst_node,
            CAST(operation AS VARCHAR) AS operation,
            CAST(timestamp_rec AS BIGINT) AS timestamp_rec,
            CAST(event_uuid AS VARCHAR) AS event_uuid
        FROM event_table
        WHERE timestamp_rec >= {start_ns}
          AND timestamp_rec < {end_ns}
        {order_sql}
        {limit_sql}
    """

    df = con.execute(query).df()

    for col in ["src_node", "dst_node", "operation"]:
        df[col] = df[col].astype(str).str.strip()

    df["timestamp_rec"] = pd.to_numeric(
        df["timestamp_rec"],
        errors="coerce"
    )

    df = df.dropna(
        subset=[
            "src_node",
            "dst_node",
            "timestamp_rec",
        ]
    )

    df["timestamp_rec"] = df["timestamp_rec"].astype(np.int64)

    df = df.drop_duplicates(
        subset=["event_uuid"]
    ).reset_index(drop=True)

    print(
        f"{name:30s} | "
        f"Full events: {total:>12,} | "
        f"Loaded: {len(df):>10,}"
    )

    return {
        "events": df,
        "total_events": total,
    }


WINDOW_DATA = {}

# Attack windows: load all event rows (approximately 260K each).
for name, config in ATTACK_WINDOWS.items():

    start_ns, end_ns = attack_bounds(config)

    loaded = load_events(
        name,
        start_ns,
        end_ns,
        MAX_EVENTS_PER_ATTACK
    )

    WINDOW_DATA[name] = {
        **loaded,
        "date": config["date"],
        "kind": "attack",
        "ground_truth_name": config["ground_truth"],
    }


# Benign training: sample each available official training day.
benign_training_parts = []
benign_training_inventory = []

for date_text in USABLE_TRAIN_DATES:

    start_ns, end_ns = full_day_bounds(date_text)

    loaded = load_events(
        "benign_train_" + date_text,
        start_ns,
        end_ns,
        MAX_EVENTS_PER_BENIGN_DAY
    )

    benign_training_parts.append(loaded["events"])

    benign_training_inventory.append({
        "date": date_text,
        "complete_events": loaded["total_events"],
        "sampled_events": len(loaded["events"]),
    })

benign_train_events = pd.concat(
    benign_training_parts,
    ignore_index=True
).drop_duplicates(
    subset=["event_uuid"]
).reset_index(drop=True)

print("\nCombined benign training events:")
print(len(benign_train_events))


# Benign validation.
v_start, v_end = full_day_bounds(VALIDATION_DATE)

validation_loaded = load_events(
    "benign_validation",
    v_start,
    v_end,
    MAX_EVENTS_PER_EVALUATION_DAY
)

benign_validation_events = validation_loaded["events"]


# Benign test.
bt_start, bt_end = full_day_bounds(BENIGN_TEST_DATE)

benign_test_loaded = load_events(
    "benign_test",
    bt_start,
    bt_end,
    MAX_EVENTS_PER_EVALUATION_DAY
)

benign_test_events = benign_test_loaded["events"]


# =============================================================================
# 7. VERIFY THE INDEX-ID JOIN STRATEGY
# =============================================================================

print("\n" + "=" * 90)
print("STEP 6 — INSPECTING NODE TABLE SCHEMAS")
print("=" * 90)

NODE_TABLE_SPECS = [
    {
        "table": "subject_node_table",
        "type": "subject",
        "attributes": ["path", "cmd"],
    },
    {
        "table": "file_node_table",
        "type": "file",
        "attributes": ["path"],
    },
    {
        "table": "netflow_node_table",
        "type": "netflow",
        "attributes": [
            "src_addr",
            "src_port",
            "dst_addr",
            "dst_port",
        ],
    },
]

def table_columns(table_name):

    return {
        row[1]
        for row in con.execute(
            f"PRAGMA table_info('{table_name}')"
        ).fetchall()
    }

for spec in NODE_TABLE_SPECS:

    cols = table_columns(spec["table"])

    print(spec["table"], sorted(cols))

    if "index_id" not in cols or "node_uuid" not in cols:
        raise RuntimeError(
            f"{spec['table']} must contain index_id and node_uuid."
        )


# =============================================================================
# 8. LOAD OFFICIAL GROUND TRUTH UUIDS
# =============================================================================

print("\n" + "=" * 90)
print("STEP 7 — DOWNLOADING ATTACK GROUND TRUTH")
print("=" * 90)

GROUND_TRUTH_URLS = {
    "browser_extension": (
        "https://raw.githubusercontent.com/ubc-provenance/PIDSMaker/"
        "main/ground_truth/orthrus/E3-THEIA/"
        "node_Browser_Extension_Drakon_Dropper.csv"
    ),
    "firefox_backdoor": (
        "https://raw.githubusercontent.com/ubc-provenance/PIDSMaker/"
        "main/ground_truth/orthrus/E3-THEIA/"
        "node_Firefox_Backdoor_Drakon_In_Memory.csv"
    ),
}

def load_gt_uuids(url):

    response = requests.get(url, timeout=90)
    response.raise_for_status()

    identifiers = set()

    reader = csv.reader(
        io.StringIO(response.text)
    )

    for row in reader:

        if not row:
            continue

        value = str(row[0]).strip().strip('"')

        if value.lower() in {
            "uuid",
            "node_uuid",
            "id",
        }:
            continue

        if value:
            identifiers.add(value.upper())

    if not identifiers:
        raise RuntimeError(
            "No UUIDs found in downloaded ground-truth file."
        )

    return identifiers


GT_BROWSER_UUIDS = load_gt_uuids(
    GROUND_TRUTH_URLS["browser_extension"]
)

GT_FIREFOX_UUIDS = load_gt_uuids(
    GROUND_TRUTH_URLS["firefox_backdoor"]
)

print("Browser-extension UUIDs:", len(GT_BROWSER_UUIDS))
print("Firefox-backdoor UUIDs:", len(GT_FIREFOX_UUIDS))


# =============================================================================
# 9. MAP GROUND-TRUTH UUIDS TO GRAPH INDEX IDs
# =============================================================================

print("\n" + "=" * 90)
print("STEP 8 — MAPPING GROUND-TRUTH UUIDs TO INDEX IDs")
print("=" * 90)

def map_uuids_to_index_ids(uuid_set):

    uuid_values = sorted({
        str(uid).upper().strip()
        for uid in uuid_set
    })

    uuid_to_index = {}

    batch_size = 20_000

    for start in range(0, len(uuid_values), batch_size):

        batch = uuid_values[
            start:start + batch_size
        ]

        uuid_df = pd.DataFrame({
            "candidate_uuid": batch
        })

        con.register(
            "candidate_ground_truth_uuids",
            uuid_df
        )

        try:

            for spec in NODE_TABLE_SPECS:

                table_name = spec["table"]

                query = f"""
                    SELECT
                        CAST(n.index_id AS VARCHAR) AS index_id,
                        UPPER(TRIM(CAST(n.node_uuid AS VARCHAR))) AS node_uuid
                    FROM {quote_identifier(table_name)} n
                    INNER JOIN candidate_ground_truth_uuids c
                    ON UPPER(TRIM(CAST(n.node_uuid AS VARCHAR)))
                       = c.candidate_uuid
                """

                rows = con.execute(query).fetchall()

                for index_id, node_uuid in rows:

                    uuid_to_index[str(node_uuid)] = str(index_id)

        finally:

            con.unregister(
                "candidate_ground_truth_uuids"
            )

    mapped_ids = set(uuid_to_index.values())

    unmapped = set(uuid_values) - set(uuid_to_index.keys())

    print(
        f"Ground-truth UUIDs: {len(uuid_values)} | "
        f"Mapped to index IDs: {len(mapped_ids)} | "
        f"Unmapped UUIDs: {len(unmapped)}"
    )

    return {
        "uuid_to_index": uuid_to_index,
        "index_ids": mapped_ids,
        "unmapped": unmapped,
    }


GT_BROWSER_MAP = map_uuids_to_index_ids(
    GT_BROWSER_UUIDS
)

GT_FIREFOX_MAP = map_uuids_to_index_ids(
    GT_FIREFOX_UUIDS
)

GT_BY_CAMPAIGN = {
    "attack_browser_extension": GT_BROWSER_MAP["index_ids"],
    "attack_firefox_backdoor": GT_FIREFOX_MAP["index_ids"],
}

if not GT_BROWSER_MAP["index_ids"]:
    raise RuntimeError(
        "Browser-extension ground truth could not be mapped to index IDs. "
        "Check node UUID formats and node table contents."
    )

if not GT_FIREFOX_MAP["index_ids"]:
    raise RuntimeError(
        "Firefox-backdoor ground truth could not be mapped to index IDs."
    )


# =============================================================================
# 10. LOAD NODE METADATA USING INDEX IDs
# =============================================================================

print("\n" + "=" * 90)
print("STEP 9 — MAPPING EVENT INDEX IDs TO NODE METADATA")
print("=" * 90)

def collect_event_node_ids(edge_df):

    return set(
        edge_df["src_node"].astype(str)
    ).union(
        set(edge_df["dst_node"].astype(str))
    )


ALL_EDGE_DATA = {
    "benign_train": benign_train_events,
    "benign_validation": benign_validation_events,
    "benign_test": benign_test_events,
}

for name in ATTACK_WINDOWS:
    ALL_EDGE_DATA[name] = WINDOW_DATA[name]["events"]


def load_node_metadata(index_ids):

    index_ids = sorted({
        str(x).strip()
        for x in index_ids
        if str(x).strip()
    })

    metadata = {}

    batch_size = 20_000

    for batch_start in range(
        0,
        len(index_ids),
        batch_size
    ):

        batch = index_ids[
            batch_start:batch_start + batch_size
        ]

        id_df = pd.DataFrame({
            "candidate_index_id": batch
        })

        con.register(
            "candidate_index_ids",
            id_df
        )

        try:

            for spec in NODE_TABLE_SPECS:

                table_name = spec["table"]
                node_type = spec["type"]

                cols = table_columns(table_name)

                attrs = [
                    col
                    for col in spec["attributes"]
                    if col in cols
                ]

                if attrs:

                    attr_expr = [
                        "COALESCE(CAST(n."
                        + quote_identifier(col)
                        + " AS VARCHAR), '')"
                        for col in attrs
                    ]

                    display_expr = (
                        "concat_ws(' ', "
                        + ", ".join(attr_expr)
                        + ")"
                    )

                else:

                    display_expr = "''"

                query = f"""
                    SELECT
                        CAST(n.index_id AS VARCHAR) AS index_id,
                        UPPER(TRIM(CAST(n.node_uuid AS VARCHAR))) AS node_uuid,
                        '{node_type}' AS node_type,
                        {display_expr} AS display
                    FROM {quote_identifier(table_name)} n
                    INNER JOIN candidate_index_ids c
                    ON CAST(n.index_id AS VARCHAR) = c.candidate_index_id
                """

                rows = con.execute(query).fetchall()

                for index_id, node_uuid, nt, display_text in rows:
                    metadata[str(index_id)] = {
                        "uuid": str(node_uuid),
                        "type": str(nt),
                        "display": str(display_text or "").strip(),
                    }

        finally:

            con.unregister(
                "candidate_index_ids"
            )

    return metadata


METADATA = {}

for name, edges in ALL_EDGE_DATA.items():

    ids = collect_event_node_ids(edges)

    mapped = load_node_metadata(ids)

    METADATA[name] = mapped

    type_counts = defaultdict(int)

    for details in mapped.values():
        type_counts[details["type"]] += 1

    coverage = (
        len(mapped) / len(ids)
        if ids else 0.0
    )

    print(
        f"{name:25s} | "
        f"events={len(edges):>9,} | "
        f"nodes={len(ids):>9,} | "
        f"mapped={len(mapped):>9,} | "
        f"coverage={coverage:.2%} | "
        f"types={dict(type_counts)}"
    )

    if coverage < 0.80:
        raise RuntimeError(
            f"Node metadata coverage for {name} is only {coverage:.1%}. "
            "The identifier join needs further investigation."
        )


# Attach the corrected metadata to each attack item.
for name in ATTACK_WINDOWS:
    WINDOW_DATA[name]["metadata"] = METADATA[name]


# =============================================================================
# 11. VERIFY GROUND-TRUTH VISIBILITY BEFORE TRAINING
# =============================================================================

print("\n" + "=" * 90)
print("STEP 10 — GROUND-TRUTH VISIBILITY CHECK")
print("=" * 90)

for name in ATTACK_WINDOWS:

    observed_ids = collect_event_node_ids(
        WINDOW_DATA[name]["events"]
    )

    gt_ids = GT_BY_CAMPAIGN[name]

    visible = observed_ids.intersection(gt_ids)

    visible_process = [
        uid for uid in visible
        if METADATA[name].get(
            uid,
            {}
        ).get("type") == "subject"
    ]

    print(
        f"{name:30s} | "
        f"Mapped GT={len(gt_ids):>4} | "
        f"Visible GT={len(visible):>4} | "
        f"Visible process GT={len(visible_process):>4}"
    )

    if len(visible) == 0:
        raise RuntimeError(
            f"No ground-truth index IDs are visible in {name}. "
            "The pipeline has stopped before training."
        )

    if len(visible_process) == 0:
        print(
            "WARNING: no known malicious process nodes are visible "
            "in this specific event window."
        )


# =============================================================================
# 12. DEFINE FEATURES
# =============================================================================

print("\n" + "=" * 90)
print("STEP 11 — DEFINING NODE FEATURES")
print("=" * 90)

OPERATIONS = [
    "EVENT_CONNECT",
    "EVENT_EXECUTE",
    "EVENT_OPEN",
    "EVENT_READ",
    "EVENT_RECVFROM",
    "EVENT_RECVMSG",
    "EVENT_SENDMSG",
    "EVENT_SENDTO",
    "EVENT_WRITE",
    "EVENT_CLONE",
]

BASE_FEATURES = [
    "log_in_degree",
    "log_out_degree",
    "log_total_degree",
    "log_in_unique_neighbors",
    "log_out_unique_neighbors",
    "log_active_event_count",
    "log_activity_span_s",
    "mean_gap_s",
    "std_gap_s",
    "operation_entropy",
    "type_subject",
    "type_file",
    "type_netflow",
    "type_unknown",
]

OP_FEATURES = []

for i in range(len(OPERATIONS)):
    OP_FEATURES.extend([
        f"log_in_operation_{i}",
        f"log_out_operation_{i}",
    ])

GRAPH_CONTEXT_FEATURES = [
    "log_mean_out_neighbor_degree",
    "log_mean_in_neighbor_degree",
    "out_neighbor_type_diversity",
    "in_neighbor_type_diversity",
]

AGGREGATE_FEATURES = BASE_FEATURES + OP_FEATURES

GRAPH_FEATURES = AGGREGATE_FEATURES + GRAPH_CONTEXT_FEATURES


# =============================================================================
# 13. FEATURE ENGINEERING
# =============================================================================

def build_node_features(
    edge_df,
    metadata,
    fixed_node_ids=None,
):

    edges = edge_df[
        [
            "src_node",
            "dst_node",
            "operation",
            "timestamp_rec",
        ]
    ].copy()

    if fixed_node_ids is None:

        nodes = sorted(
            set(edges["src_node"])
            .union(set(edges["dst_node"]))
        )

    else:

        nodes = sorted({
            str(x)
            for x in fixed_node_ids
        })

    index = pd.Index(
        nodes,
        name="node_id"
    )

    x = pd.DataFrame(index=index)

    if edges.empty:

        for col in GRAPH_FEATURES:
            x[col] = 0.0

        return x[GRAPH_FEATURES].fillna(0).astype(np.float32)

    # Node types.
    node_types = {
        uid: metadata.get(
            uid,
            {}
        ).get(
            "type",
            "unknown"
        )
        for uid in nodes
    }

    for nt in [
        "subject",
        "file",
        "netflow",
        "unknown",
    ]:

        x["type_" + nt] = [
            float(node_types.get(uid) == nt)
            for uid in nodes
        ]

    # Graph degree and unique neighbours.
    out_degree = edges.groupby("src_node").size()
    in_degree = edges.groupby("dst_node").size()

    out_unique = edges.groupby("src_node")["dst_node"].nunique()
    in_unique = edges.groupby("dst_node")["src_node"].nunique()

    out_d = out_degree.reindex(index).fillna(0)
    in_d = in_degree.reindex(index).fillna(0)

    x["log_in_degree"] = np.log1p(in_d)
    x["log_out_degree"] = np.log1p(out_d)
    x["log_total_degree"] = np.log1p(in_d + out_d)

    x["log_in_unique_neighbors"] = np.log1p(
        in_unique.reindex(index).fillna(0)
    )

    x["log_out_unique_neighbors"] = np.log1p(
        out_unique.reindex(index).fillna(0)
    )

    x["log_active_event_count"] = np.log1p(in_d + out_d)

    # Operation counts.
    for i, operation in enumerate(OPERATIONS):

        subset = edges[
            edges["operation"] == operation
        ]

        out_counts = subset.groupby("src_node").size()
        in_counts = subset.groupby("dst_node").size()

        x[f"log_out_operation_{i}"] = np.log1p(
            out_counts.reindex(index).fillna(0)
        )

        x[f"log_in_operation_{i}"] = np.log1p(
            in_counts.reindex(index).fillna(0)
        )

    # Temporal activity.
    src_times = edges[
        ["src_node", "timestamp_rec"]
    ].rename(columns={"src_node": "node"})

    dst_times = edges[
        ["dst_node", "timestamp_rec"]
    ].rename(columns={"dst_node": "node"})

    times = pd.concat(
        [src_times, dst_times],
        ignore_index=True
    )

    summary = times.groupby("node")[
        "timestamp_rec"
    ].agg(["min", "max"])

    span_s = (
        summary["max"] - summary["min"]
    ) / 1_000_000_000.0

    x["log_activity_span_s"] = np.log1p(
        span_s.reindex(index).fillna(0)
    )

    times = times.sort_values(
        ["node", "timestamp_rec"]
    ).copy()

    times["gap_s"] = (
        times.groupby("node")["timestamp_rec"].diff()
        / 1_000_000_000.0
    )

    gap_stats = times.groupby("node")["gap_s"].agg(
        ["mean", "std"]
    )

    x["mean_gap_s"] = (
        gap_stats["mean"].reindex(index).fillna(0)
    )

    x["std_gap_s"] = (
        gap_stats["std"].reindex(index).fillna(0)
    )

    # Operation entropy.
    src_ops = edges[
        ["src_node", "operation"]
    ].rename(columns={"src_node": "node"})

    dst_ops = edges[
        ["dst_node", "operation"]
    ].rename(columns={"dst_node": "node"})

    endpoint_ops = pd.concat(
        [src_ops, dst_ops],
        ignore_index=True
    )

    op_matrix = endpoint_ops.groupby(
        ["node", "operation"]
    ).size().unstack(fill_value=0)

    if len(op_matrix.columns):

        values = (
            op_matrix.reindex(index)
            .fillna(0)
            .to_numpy(dtype=float)
        )

        totals = values.sum(axis=1)

        probabilities = values / np.maximum(
            totals[:, None],
            1.0
        )

        entropy = -np.sum(
            probabilities * np.log(probabilities + 1e-12),
            axis=1
        )

        x["operation_entropy"] = entropy

    else:

        x["operation_entropy"] = 0.0

    # Graph-neighbour context.
    degree_map = (in_d + out_d).to_dict()

    pairs = edges[
        ["src_node", "dst_node"]
    ].copy()

    pairs["dst_degree"] = (
        pairs["dst_node"].map(degree_map).fillna(0)
    )

    pairs["src_degree"] = (
        pairs["src_node"].map(degree_map).fillna(0)
    )

    pairs["src_type"] = (
        pairs["src_node"].map(node_types).fillna("unknown")
    )

    pairs["dst_type"] = (
        pairs["dst_node"].map(node_types).fillna("unknown")
    )

    out_neighbour_degree = pairs.groupby(
        "src_node"
    )["dst_degree"].mean()

    in_neighbour_degree = pairs.groupby(
        "dst_node"
    )["src_degree"].mean()

    out_diversity = pairs.groupby(
        "src_node"
    )["dst_type"].nunique()

    in_diversity = pairs.groupby(
        "dst_node"
    )["src_type"].nunique()

    x["log_mean_out_neighbor_degree"] = np.log1p(
        out_neighbour_degree.reindex(index).fillna(0)
    )

    x["log_mean_in_neighbor_degree"] = np.log1p(
        in_neighbour_degree.reindex(index).fillna(0)
    )

    x["out_neighbor_type_diversity"] = (
        out_diversity.reindex(index).fillna(0)
    )

    x["in_neighbor_type_diversity"] = (
        in_diversity.reindex(index).fillna(0)
    )

    x = x.replace(
        [np.inf, -np.inf],
        0
    ).fillna(0)

    return x.reindex(
        columns=GRAPH_FEATURES,
        fill_value=0
    ).astype(np.float32)


# =============================================================================
# 14. BUILD ALL FEATURE TABLES
# =============================================================================

print("\n" + "=" * 90)
print("STEP 12 — BUILDING FEATURE TABLES")
print("=" * 90)

BENIGN_TRAIN_METADATA = METADATA["benign_train"]
BENIGN_VALIDATION_METADATA = METADATA["benign_validation"]
BENIGN_TEST_METADATA = METADATA["benign_test"]

benign_train_features = build_node_features(
    benign_train_events,
    BENIGN_TRAIN_METADATA
)

benign_validation_features = build_node_features(
    benign_validation_events,
    BENIGN_VALIDATION_METADATA
)

benign_test_features = build_node_features(
    benign_test_events,
    BENIGN_TEST_METADATA
)

print(
    "Benign training nodes:",
    len(benign_train_features)
)

print(
    "Benign validation nodes:",
    len(benign_validation_features)
)

print(
    "Benign test nodes:",
    len(benign_test_features)
)

for name in ATTACK_WINDOWS:

    item = WINDOW_DATA[name]

    item["features"] = build_node_features(
        item["events"],
        item["metadata"]
    )

    print(
        name,
        "| nodes:",
        len(item["features"])
    )


# =============================================================================
# 15. HELPER FUNCTIONS AND METRICS
# =============================================================================

def model_scores(model, feature_table, feature_columns):

    probabilities = model.predict_proba(
        feature_table[feature_columns]
    )

    positive_index = list(model.classes_).index(1)

    return pd.Series(
        probabilities[:, positive_index],
        index=feature_table.index,
        name="attack_probability"
    )


def node_type_series(feature_index, metadata):

    return pd.Series(
        {
            uid: metadata.get(
                uid,
                {}
            ).get(
                "type",
                "unknown"
            )
            for uid in feature_index
        }
    )


def ground_truth_labels(feature_index, ground_truth_ids):

    return np.asarray([
        int(uid in ground_truth_ids)
        for uid in feature_index
    ], dtype=int)


def top_k_metrics(y_true, scores, fraction):

    y = np.asarray(y_true, dtype=int)
    s = np.asarray(scores, dtype=float)

    if len(y) == 0 or y.sum() == 0:
        return np.nan, np.nan

    k = max(1, int(math.ceil(len(y) * fraction)))

    selected = np.argsort(-s)[:k]

    found = int(y[selected].sum())

    return found / k, found / int(y.sum())


def evaluate_attribution(
    y_true,
    scores,
    threshold,
    benign_process_fpr=None
):

    y = np.asarray(y_true, dtype=int)
    s = np.asarray(scores, dtype=float)

    result = {}

    if len(y) == 0 or y.sum() == 0:

        return {
            "average_precision": np.nan,
            "roc_auc": np.nan,
            "f1": np.nan,
            "balanced_accuracy": np.nan,
            "precision_at_1pct": np.nan,
            "recall_at_1pct": np.nan,
            "precision_at_5pct": np.nan,
            "recall_at_5pct": np.nan,
        }

    if len(np.unique(y)) == 2:

        result["average_precision"] = float(
            average_precision_score(y, s)
        )

        result["roc_auc"] = float(
            roc_auc_score(y, s)
        )

    else:

        result["average_precision"] = np.nan
        result["roc_auc"] = np.nan

    prediction = (s >= threshold).astype(int)

    result["f1"] = float(
        f1_score(y, prediction, zero_division=0)
    )

    result["balanced_accuracy"] = float(
        balanced_accuracy_score(y, prediction)
    )

    p1, r1 = top_k_metrics(y, s, 0.01)
    p5, r5 = top_k_metrics(y, s, 0.05)

    result["precision_at_1pct"] = p1
    result["recall_at_1pct"] = r1
    result["precision_at_5pct"] = p5
    result["recall_at_5pct"] = r5

    if benign_process_fpr is not None:
        result["benign_process_fpr"] = benign_process_fpr

    return result


# =============================================================================
# 16. THRESHOLD CALIBRATION
# =============================================================================

def calibrate_thresholds(
    model,
    validation_features,
    validation_metadata,
    feature_columns
):

    scores = model_scores(
        model,
        validation_features,
        feature_columns
    )

    threshold_all = float(
        np.quantile(
            scores.to_numpy(),
            VALIDATION_QUANTILE
        )
    )

    node_types = node_type_series(
        validation_features.index,
        validation_metadata
    )

    process_ids = node_types[
        node_types == "subject"
    ].index

    process_scores = scores.reindex(
        process_ids
    ).dropna()

    if len(process_scores) >= 10:

        threshold_process = float(
            np.quantile(
                process_scores.to_numpy(),
                VALIDATION_QUANTILE
            )
        )

    else:

        threshold_process = threshold_all

    return {
        "threshold_all": threshold_all,
        "threshold_process": threshold_process,
        "validation_nodes": len(scores),
        "validation_processes": len(process_scores),
    }


# =============================================================================
# 17. TRAINING FUNCTION
# =============================================================================

def train_view(
    attack_train_features,
    benign_train_features,
    benign_validation_features,
    training_ground_truth_ids,
    feature_columns,
    seed,
    model_name,
):

    positive_mask = (
        attack_train_features.index.isin(
            training_ground_truth_ids
        )
    )

    positives = attack_train_features.loc[
        positive_mask,
        feature_columns
    ].copy()

    negatives = benign_train_features.loc[
        ~benign_train_features.index.isin(
            training_ground_truth_ids
        ),
        feature_columns
    ].copy()

    if len(positives) < 3:

        raise RuntimeError(
            f"{model_name}: only {len(positives)} visible "
            "malicious training nodes. Check GT-to-index mapping."
        )

    if len(negatives) < 20:
        raise RuntimeError("Insufficient benign training nodes.")

    negative_count = min(
        len(negatives),
        MAX_BENIGN_TRAIN_NODES
    )

    negatives = negatives.sample(
        n=negative_count,
        random_state=seed
    )

    X = pd.concat(
        [positives, negatives],
        axis=0
    )

    y = np.concatenate([
        np.ones(len(positives), dtype=int),
        np.zeros(len(negatives), dtype=int),
    ])

    model = RandomForestClassifier(
        n_estimators=RF_TREES,
        max_depth=RF_MAX_DEPTH,
        min_samples_leaf=RF_MIN_SAMPLES_LEAF,
        max_features="sqrt",
        class_weight="balanced_subsample",
        random_state=seed,
        n_jobs=-1,
    )

    model.fit(
        X[feature_columns],
        y
    )

    thresholds = calibrate_thresholds(
        model,
        benign_validation_features,
        METADATA["benign_validation"],
        feature_columns
    )

    print("\n", model_name)

    print("Known attack training nodes:", len(positives))
    print("Benign training nodes:", len(negatives))
    print("Validation threshold:", thresholds["threshold_all"])
    print("Process threshold:", thresholds["threshold_process"])

    return {
        "model": model,
        "feature_columns": list(feature_columns),
        "threshold_all": thresholds["threshold_all"],
        "threshold_process": thresholds["threshold_process"],
        "threshold_metadata": thresholds,
        "name": model_name,
    }


# =============================================================================
# 18. PROBLEM 1 — CROSS-CAMPAIGN ATTRIBUTION
# =============================================================================

print("\n" + "=" * 90)
print("PROBLEM 1 — CROSS-CAMPAIGN ATTACK ATTRIBUTION")
print("=" * 90)

CAMPAIGNS = [
    "attack_browser_extension",
    "attack_firefox_backdoor",
]

performance_rows = []
robustness_rows = []
importance_rows = []

FOLD_MODELS = {}

for fold_index, train_name in enumerate(CAMPAIGNS):

    test_name = CAMPAIGNS[1 - fold_index]

    print("\n" + "-" * 80)
    print("FOLD", fold_index + 1)
    print("Training attack:", train_name)
    print("Held-out attack:", test_name)
    print("-" * 80)

    train_item = WINDOW_DATA[train_name]
    test_item = WINDOW_DATA[test_name]

    gt_train = GT_BY_CAMPAIGN[train_name]
    gt_test = GT_BY_CAMPAIGN[test_name]

    test_features = test_item["features"]

    y_test = ground_truth_labels(
        test_features.index,
        gt_test
    )

    visible_test_positives = int(y_test.sum())

    train_visible = int(
        test_item["features"].index.isin(gt_test).sum()
    )

    print(
        "Visible test ground-truth nodes:",
        visible_test_positives
    )

    train_gt_visible = int(
        train_item["features"].index.isin(gt_train).sum()
    )

    print(
        "Visible training ground-truth nodes:",
        train_gt_visible
    )

    if visible_test_positives == 0 or train_gt_visible == 0:

        raise RuntimeError(
            "Ground-truth nodes were not visible in a campaign. "
            "The corrected mapping still requires investigation."
        )

    # Aggregate baseline.
    aggregate_bundle = train_view(
        train_item["features"],
        benign_train_features,
        benign_validation_features,
        gt_train,
        AGGREGATE_FEATURES,
        SEED + fold_index,
        "Aggregate baseline"
    )

    # Aggregate plus graph context.
    graph_bundle = train_view(
        train_item["features"],
        benign_train_features,
        benign_validation_features,
        gt_train,
        GRAPH_FEATURES,
        SEED + fold_index,
        "Graph-context model"
    )

    FOLD_MODELS[fold_index] = {
        "training_attack": train_name,
        "testing_attack": test_name,
        "ground_truth_train": gt_train,
        "ground_truth_test": gt_test,
        "attack_test": test_item,
        "aggregate": aggregate_bundle,
        "graph": graph_bundle,
    }

    # Compare models.
    for model_name, bundle in [
        ("Aggregate baseline", aggregate_bundle),
        ("Graph-context model", graph_bundle),
    ]:

        attack_scores = model_scores(
            bundle["model"],
            test_features,
            bundle["feature_columns"]
        )

        benign_scores = model_scores(
            bundle["model"],
            benign_test_features,
            bundle["feature_columns"]
        )

        benign_types = node_type_series(
            benign_test_features.index,
            BENIGN_TEST_METADATA
        )

        benign_process_ids = benign_types[
            benign_types == "subject"
        ].index

        benign_process_values = benign_scores.reindex(
            benign_process_ids
        ).dropna()

        benign_fpr = float(
            np.mean(
                benign_process_values.to_numpy()
                >= bundle["threshold_process"]
            )
        )

        metrics = evaluate_attribution(
            y_test,
            attack_scores.to_numpy(),
            bundle["threshold_all"],
            benign_process_fpr=benign_fpr
        )

        row = {
            "fold": fold_index + 1,
            "training_attack": train_name,
            "testing_attack": test_name,
            "model": model_name,
            "visible_attack_nodes": visible_test_positives,
            "benign_test_process_fpr": benign_fpr,
            **metrics,
        }

        performance_rows.append(row)

        print("\n", model_name)

        for key, value in metrics.items():

            if pd.notna(value):
                print(f"{key:30s}: {value:.4f}")

    # Feature importance.
    importance = pd.DataFrame({
        "feature": GRAPH_FEATURES,
        "importance": graph_bundle[
            "model"
        ].feature_importances_,
    }).sort_values(
        "importance",
        ascending=False
    )

    for _, r in importance.iterrows():

        importance_rows.append({
            "fold": fold_index + 1,
            "feature": r["feature"],
            "importance": r["importance"],
        })


# =============================================================================
# 19. PROBLEM 1 — MISSING EVENT EXPERIMENT
# =============================================================================

print("\n" + "=" * 90)
print("PROBLEM 1 — MISSING TELEMETRY ROBUSTNESS")
print("=" * 90)

for fold_index, fold in FOLD_MODELS.items():

    item = fold["attack_test"]

    clean_edges = item["events"]

    clean_features = item["features"]

    metadata = item["metadata"]

    y_test = ground_truth_labels(
        clean_features.index,
        fold["ground_truth_test"]
    )

    print("\nFold:", fold_index + 1)

    for missing_rate in MISSING_EVENT_RATES:

        repetitions = (
            1 if missing_rate == 0
            else MISSING_EVENT_REPEATS
        )

        for repeat in range(repetitions):

            rng = np.random.default_rng(
                SEED
                + fold_index * 10000
                + int(missing_rate * 1000)
                + repeat
            )

            if missing_rate == 0:
                degraded_edges = clean_edges
                degraded_features = clean_features

            else:

                keep = (
                    rng.random(len(clean_edges))
                    >= missing_rate
                )

                degraded_edges = clean_edges.loc[
                    keep
                ].copy()

                degraded_features = build_node_features(
                    degraded_edges,
                    metadata,
                    fixed_node_ids=clean_features.index
                )

            for model_name, bundle in [
                ("Aggregate baseline", fold["aggregate"]),
                ("Graph-context model", fold["graph"]),
            ]:

                scores = model_scores(
                    bundle["model"],
                    degraded_features,
                    bundle["feature_columns"]
                )

                metrics = evaluate_attribution(
                    y_test,
                    scores.to_numpy(),
                    bundle["threshold_all"]
                )

                robustness_rows.append({
                    "fold": fold_index + 1,
                    "model": model_name,
                    "missing_rate": missing_rate,
                    "repeat": repeat + 1,
                    "edges_before": len(clean_edges),
                    "edges_after": len(degraded_edges),
                    **metrics,
                })

        print(
            f"Missing {missing_rate:.0%}: "
            f"{repetitions} repetition(s)"
        )


# =============================================================================
# 20. PROBLEM 2 — TEMPORAL PROVENANCE INTERVENTION
# =============================================================================

print("\n" + "=" * 90)
print("PROBLEM 2 — GRAPH-GUIDED INTERVENTION")
print("=" * 90)

def graph_intervention_experiment(
    edges,
    features,
    metadata,
    probabilities,
    ground_truth,
    process_threshold,
    fold_number,
):

    types = {
        uid: metadata.get(
            uid,
            {}
        ).get(
            "type",
            "unknown"
        )
        for uid in features.index
    }

    displays = {
        uid: metadata.get(
            uid,
            {}
        ).get(
            "display",
            ""
        )
        for uid in features.index
    }

    p = probabilities.to_dict()

    processes = {
        uid
        for uid in features.index
        if types.get(uid) == "subject"
    }

    suspicious = [
        uid
        for uid in processes
        if p.get(uid, 0.0) >= process_threshold
    ]

    suspicious = sorted(
        suspicious,
        key=lambda uid: p.get(uid, 0.0),
        reverse=True
    )[:MAX_SUSPICIOUS_SOURCES]

    if not suspicious:

        suspicious = sorted(
            processes,
            key=lambda uid: p.get(uid, 0.0),
            reverse=True
        )[:MAX_SUSPICIOUS_SOURCES]

    suspicious_set = set(suspicious)

    # All network nodes are targets.
    # File nodes with potentially sensitive paths are also targets.
    sensitive_patterns = [
        "/etc/passwd",
        "/etc/shadow",
        "/.ssh/",
        "/home/admin/",
    ]

    targets = set()

    for uid in features.index:

        nt = types.get(uid, "unknown")

        path = str(displays.get(uid, "")).lower()

        if nt == "netflow":
            targets.add(uid)

        elif nt == "file" and any(
            pattern in path
            for pattern in sensitive_patterns
        ):
            targets.add(uid)

    if not targets:
        print("No target nodes identified.")
        return []

    incoming = edges[
        edges["src_node"].isin(suspicious_set)
        & edges["dst_node"].isin(processes)
    ][
        ["src_node", "dst_node", "timestamp_rec"]
    ].rename(
        columns={
            "src_node": "source",
            "dst_node": "candidate",
            "timestamp_rec": "time_in",
        }
    )

    candidate_ids = set(incoming["candidate"])

    outgoing = edges[
        edges["src_node"].isin(candidate_ids)
        & edges["dst_node"].isin(targets)
    ][
        ["src_node", "dst_node", "timestamp_rec"]
    ].rename(
        columns={
            "src_node": "candidate",
            "dst_node": "target",
            "timestamp_rec": "time_out",
        }
    )

    motifs = incoming.merge(
        outgoing,
        on="candidate",
        how="inner"
    )

    if not motifs.empty:

        motifs = motifs[
            (motifs["time_out"] >= motifs["time_in"])
            & (motifs["source"] != motifs["candidate"])
            & (motifs["target"] != motifs["candidate"])
        ].drop_duplicates(
            subset=["source", "candidate", "target"]
        )

    motif_counts = {}

    if not motifs.empty:

        motif_counts = motifs.groupby(
            "candidate"
        ).size().to_dict()

    # Neighbour map.
    neighbours = defaultdict(set)

    for src, dst in edges[
        ["src_node", "dst_node"]
    ].itertuples(index=False, name=None):

        neighbours[src].add(dst)
        neighbours[dst].add(src)

    rows = []

    for uid in candidate_ids:

        nbs = neighbours.get(uid, set())

        low_risk_neighbours = sum(
            p.get(other, 0.0) < 0.20
            for other in nbs
        )

        motif_count = int(
            motif_counts.get(uid, 0)
        )

        utility = motif_count / (
            1.0 + 0.25 * low_risk_neighbours
        )

        rows.append({
            "node_id": uid,
            "probability": p.get(uid, 0.0),
            "degree": float(features.loc[uid, "log_total_degree"]),
            "motifs": motif_count,
            "low_risk_neighbours": low_risk_neighbours,
            "utility": utility,
            "display": displays.get(uid, ""),
        })

    if not rows:
        return []

    candidates = pd.DataFrame(rows)

    chosen = [

        (
            "Threat-score-only",
            candidates.sort_values(
                ["probability", "degree"],
                ascending=False
            ).iloc[0]
        ),

        (
            "Highest-degree",
            candidates.sort_values(
                ["degree", "probability"],
                ascending=False
            ).iloc[0]
        ),

        (
            "Temporal-motif-planner",
            candidates.sort_values(
                ["utility", "motifs", "probability"],
                ascending=False
            ).iloc[0]
        ),

        (
            "Random-candidate",
            candidates.sample(
                n=1,
                random_state=SEED + fold_number
            ).iloc[0]
        ),
    ]

    results = []

    print("Suspicious source processes:", len(suspicious))
    print("Candidate processes:", len(candidates))
    print("Observed time-consistent motifs:", len(motifs))

    for policy, candidate in chosen:

        uid = candidate["node_id"]

        result = {
            "fold": fold_number,
            "policy": policy,
            "candidate_index_id": uid,
            "candidate_display": candidate["display"],
            "threat_probability": candidate["probability"],
            "log_degree": candidate["degree"],
            "motifs_through_candidate": candidate["motifs"],
            "low_risk_neighbours": candidate["low_risk_neighbours"],
            "known_malicious_node": int(uid in ground_truth),
        }

        results.append(result)

        print(
            f"{policy:28s} | "
            f"motifs={candidate['motifs']:>5} | "
            f"low-risk neighbours={candidate['low_risk_neighbours']:>4} | "
            f"ground truth={result['known_malicious_node']}"
        )

    return results


intervention_rows = []

for fold_index, fold in FOLD_MODELS.items():

    item = fold["attack_test"]

    bundle = fold["graph"]

    scores = model_scores(
        bundle["model"],
        item["features"],
        bundle["feature_columns"]
    )

    rows = graph_intervention_experiment(
        item["events"],
        item["features"],
        item["metadata"],
        scores,
        fold["ground_truth_test"],
        bundle["threshold_process"],
        fold_index + 1
    )

    intervention_rows.extend(rows)


# =============================================================================
# 21. PROBLEM 3 — MODEL DISAGREEMENT
# =============================================================================

print("\n" + "=" * 90)
print("PROBLEM 3 — MODEL UNCERTAINTY")
print("=" * 90)

def tree_disagreement(
    model,
    features,
    metadata,
    feature_columns,
):

    types = node_type_series(
        features.index,
        metadata
    )

    process_ids = types[
        types == "subject"
    ].index

    if len(process_ids) == 0:
        return pd.Series(dtype=float)

    X = features.loc[
        process_ids,
        feature_columns
    ]

    tree_values = []

    for tree in model.estimators_:

        probs = tree.predict_proba(X)

        classes = list(tree.classes_)

        if 1 in classes:

            values = probs[:, classes.index(1)]

        else:

            values = np.zeros(len(X))

        tree_values.append(values)

    matrix = np.vstack(tree_values).T

    return pd.Series(
        np.std(matrix, axis=1),
        index=process_ids,
        name="tree_disagreement"
    )


# =============================================================================
# 22. PROBLEM 3 — SEPARATE SAFETY SUPERVISOR
# =============================================================================

print("\n" + "=" * 90)
print("PROBLEM 3 — SAFETY SUPERVISION")
print("=" * 90)

PROTECTED_PROCESS_PATTERNS = [
    "/sbin/init",
    "systemd",
    "dbus-daemon",
    "udevd",
    "networkmanager",
    "polkitd",
    "sshd",
]

def safety_masks(
    features,
    probabilities,
    disagreement,
    metadata,
    process_threshold,
    benign_train_features,
    benign_train_metadata,
    telemetry_quality,
):

    types = node_type_series(
        features.index,
        metadata
    )

    process_mask = (
        types == "subject"
    ).to_numpy()

    displays = {
        uid: metadata.get(
            uid,
            {}
        ).get(
            "display",
            ""
        )
        for uid in features.index
    }

    protected = np.asarray([
        any(
            pattern in str(displays.get(uid, "")).lower()
            for pattern in PROTECTED_PROCESS_PATTERNS
        )
        for uid in features.index
    ])

    p = (
        probabilities.reindex(features.index)
        .fillna(0)
        .to_numpy()
    )

    degree = (
        features["log_total_degree"]
        .reindex(features.index)
        .fillna(0)
        .to_numpy()
    )

    disagreement_values = (
        disagreement.reindex(features.index)
        .fillna(1.0)
        .to_numpy()
    )

    high_risk = (
        process_mask
        & (p >= process_threshold)
    )

    train_types = node_type_series(
        benign_train_features.index,
        benign_train_metadata
    )

    train_processes = train_types[
        train_types == "subject"
    ].index

    reference_degrees = (
        benign_train_features.loc[
            train_processes,
            "log_total_degree"
        ].dropna().to_numpy()
    )

    if len(reference_degrees) == 0:
        raise RuntimeError(
            "No benign process-degree reference available."
        )

    p90 = float(np.quantile(reference_degrees, 0.90))
    p95 = float(np.quantile(reference_degrees, 0.95))

    telemetry_good = (
        telemetry_quality >= TELEMETRY_QUALITY_REQUIREMENT
    )

    # Policy A: no supervisor.
    allow_no_safety = high_risk

    # Policy B: basic degree gate.
    allow_heuristic = (
        high_risk
        & (degree <= p95)
    )

    # Policy C: separate supervisor.
    allow_supervisor = (
        high_risk
        & (disagreement_values <= MAX_TREE_DISAGREEMENT)
        & (degree <= p90)
        & (~protected)
        & telemetry_good
    )

    abstain_supervisor = (
        high_risk
        & (~allow_supervisor)
    )

    return {
        "No safety supervisor": {
            "allow": allow_no_safety,
            "abstain": np.zeros(len(features), dtype=bool),
        },
        "Simple heuristic gate": {
            "allow": allow_heuristic,
            "abstain": np.zeros(len(features), dtype=bool),
        },
        "Separate safety supervisor": {
            "allow": allow_supervisor,
            "abstain": abstain_supervisor,
        },
        "p90": p90,
        "p95": p95,
    }


def evaluate_safety(
    fold_number,
    missing_rate,
    attack_features,
    attack_scores,
    attack_disagreement,
    attack_metadata,
    attack_ground_truth,
    benign_features,
    benign_scores,
    benign_disagreement,
    benign_metadata,
    graph_bundle,
    benign_train_features,
    benign_train_metadata,
    telemetry_quality,
):

    attack_result = safety_masks(
        attack_features,
        attack_scores,
        attack_disagreement,
        attack_metadata,
        graph_bundle["threshold_process"],
        benign_train_features,
        benign_train_metadata,
        telemetry_quality
    )

    benign_result = safety_masks(
        benign_features,
        benign_scores,
        benign_disagreement,
        benign_metadata,
        graph_bundle["threshold_process"],
        benign_train_features,
        benign_train_metadata,
        telemetry_quality
    )

    attack_types = node_type_series(
        attack_features.index,
        attack_metadata
    )

    benign_types = node_type_series(
        benign_features.index,
        benign_metadata
    )

    attack_processes = set(
        attack_types[
            attack_types == "subject"
        ].index
    )

    known_attack_processes = (
        attack_processes
        & set(attack_ground_truth)
    )

    benign_processes = list(
        benign_types[
            benign_types == "subject"
        ].index
    )

    results = []

    attack_ids = list(attack_features.index)
    benign_ids = list(benign_features.index)

    for policy_name in [
        "No safety supervisor",
        "Simple heuristic gate",
        "Separate safety supervisor",
    ]:

        attack_allow = {
            uid: bool(value)
            for uid, value in zip(
                attack_ids,
                attack_result[policy_name]["allow"]
            )
        }

        attack_abstain = {
            uid: bool(value)
            for uid, value in zip(
                attack_ids,
                attack_result[policy_name]["abstain"]
            )
        }

        benign_allow = {
            uid: bool(value)
            for uid, value in zip(
                benign_ids,
                benign_result[policy_name]["allow"]
            )
        }

        benign_action_count = sum(
            benign_allow.get(uid, False)
            for uid in benign_processes
        )

        benign_false_action_rate = (
            benign_action_count / len(benign_processes)
            if benign_processes
            else np.nan
        )

        captured_known_attack = sum(
            attack_allow.get(uid, False)
            for uid in known_attack_processes
        )

        attack_capture_rate = (
            captured_known_attack / len(known_attack_processes)
            if known_attack_processes
            else np.nan
        )

        allowed_attack_count = sum(
            attack_allow.get(uid, False)
            for uid in attack_processes
        )

        allowed_precision = (
            captured_known_attack / allowed_attack_count
            if allowed_attack_count > 0
            else np.nan
        )

        high_risk_candidates = [
            uid
            for uid in attack_processes
            if attack_scores.get(
                uid,
                0.0
            ) >= graph_bundle["threshold_process"]
        ]

        abstained = sum(
            attack_abstain.get(uid, False)
            for uid in high_risk_candidates
        )

        abstention_rate = (
            abstained / len(high_risk_candidates)
            if high_risk_candidates
            else 0.0
        )

        results.append({
            "fold": fold_number,
            "missing_rate": missing_rate,
            "policy": policy_name,
            "telemetry_quality": telemetry_quality,
            "benign_processes": len(benign_processes),
            "benign_allowed": benign_action_count,
            "benign_false_action_rate": benign_false_action_rate,
            "known_malicious_processes": len(known_attack_processes),
            "known_malicious_captured": captured_known_attack,
            "attack_GT_capture_rate": attack_capture_rate,
            "known_GT_precision_among_allowed": allowed_precision,
            "attack_abstention_rate": abstention_rate,
            "benign_training_degree_p90": attack_result["p90"],
            "benign_training_degree_p95": attack_result["p95"],
        })

    return results


# =============================================================================
# 23. RUN SAFETY EXPERIMENTS
# =============================================================================

safety_rows = []

for fold_index, fold in FOLD_MODELS.items():

    item = fold["attack_test"]

    bundle = fold["graph"]

    for missing_rate in [0.0, 0.30]:

        attack_edges = item["events"]
        benign_edges = benign_test_events

        if missing_rate > 0:

            rng_a = np.random.default_rng(
                SEED + 1000 * fold_index + 10
            )

            rng_b = np.random.default_rng(
                SEED + 2000 * fold_index + 20
            )

            keep_a = (
                rng_a.random(len(attack_edges)) >= missing_rate
            )

            keep_b = (
                rng_b.random(len(benign_edges)) >= missing_rate
            )

            attack_edges = attack_edges.loc[keep_a].copy()
            benign_edges = benign_edges.loc[keep_b].copy()

        if missing_rate == 0:

            attack_features = item["features"]
            benign_features = benign_test_features

        else:

            attack_features = build_node_features(
                attack_edges,
                item["metadata"],
                fixed_node_ids=item["features"].index
            )

            benign_features = build_node_features(
                benign_edges,
                BENIGN_TEST_METADATA,
                fixed_node_ids=benign_test_features.index
            )

        attack_scores = model_scores(
            bundle["model"],
            attack_features,
            bundle["feature_columns"]
        )

        benign_scores = model_scores(
            bundle["model"],
            benign_features,
            bundle["feature_columns"]
        )

        attack_uncertainty = tree_disagreement(
            bundle["model"],
            attack_features,
            item["metadata"],
            bundle["feature_columns"]
        )

        benign_uncertainty = tree_disagreement(
            bundle["model"],
            benign_features,
            BENIGN_TEST_METADATA,
            bundle["feature_columns"]
        )

        telemetry_quality = 1.0 - missing_rate

        results = evaluate_safety(
            fold_index + 1,
            missing_rate,
            attack_features,
            attack_scores,
            attack_uncertainty,
            item["metadata"],
            fold["ground_truth_test"],
            benign_features,
            benign_scores,
            benign_uncertainty,
            BENIGN_TEST_METADATA,
            bundle,
            benign_train_features,
            BENIGN_TRAIN_METADATA,
            telemetry_quality
        )

        safety_rows.extend(results)

        print(
            f"\nFold {fold_index + 1} | "
            f"Missing events: {missing_rate:.0%}"
        )

        for row in results:

            print(
                f"{row['policy']:35s} | "
                f"Benign false-action={row['benign_false_action_rate']:.4f} | "
                f"Attack capture={row['attack_GT_capture_rate']:.4f} | "
                f"Abstention={row['attack_abstention_rate']:.4f}"
            )


# =============================================================================
# 24. CREATE GRAPH VISUALISATION
# =============================================================================

print("\n" + "=" * 90)
print("STEP 13 — CREATING PROVENANCE GRAPH VISUALISATION")
print("=" * 90)

def draw_provenance_graph(
    edges,
    metadata,
    ground_truth,
    path,
    title
):

    degree = pd.concat([
        edges["src_node"].value_counts(),
        edges["dst_node"].value_counts(),
    ]).groupby(level=0).sum()

    selected = set(
        degree.nlargest(35).index
    )

    chosen_edges = edges[
        edges["src_node"].isin(selected)
        & edges["dst_node"].isin(selected)
    ].head(220)

    graph = nx.DiGraph()

    for row in chosen_edges.itertuples(index=False):

        graph.add_edge(
            row.src_node,
            row.dst_node,
            operation=row.operation
        )

    if graph.number_of_nodes() == 0:
        print("No graph to display.")
        return

    type_colors = {
        "subject": "#4C78A8",
        "file": "#59A14F",
        "netflow": "#F28E2B",
        "unknown": "#BAB0AC",
    }

    colors = [
        type_colors.get(
            metadata.get(uid, {}).get("type", "unknown"),
            "#BAB0AC"
        )
        for uid in graph.nodes()
    ]

    pos = nx.spring_layout(
        graph,
        seed=SEED,
        k=0.8,
        iterations=60
    )

    fig, ax = plt.subplots(figsize=(16, 11))

    nx.draw_networkx_edges(
        graph,
        pos,
        ax=ax,
        arrows=True,
        arrowsize=9,
        alpha=0.35,
        width=0.8,
        edge_color="#777777"
    )

    nx.draw_networkx_nodes(
        graph,
        pos,
        ax=ax,
        node_color=colors,
        node_size=250,
        edgecolors="#333333"
    )

    malicious = [
        uid for uid in graph.nodes()
        if uid in ground_truth
    ]

    if malicious:

        nx.draw_networkx_nodes(
            graph,
            pos,
            ax=ax,
            nodelist=malicious,
            node_color="none",
            edgecolors="red",
            node_size=430,
            linewidths=2.5
        )

    labels = {}

    top_nodes = sorted(
        graph.nodes(),
        key=lambda uid: graph.degree(uid),
        reverse=True
    )[:12]

    for uid in top_nodes:

        label = metadata.get(
            uid,
            {}
        ).get(
            "display",
            uid
        )

        label = str(label).replace("\n", " ")

        labels[uid] = (
            label[:23] + "..."
            if len(label) > 26
            else label
        )

    nx.draw_networkx_labels(
        graph,
        pos,
        labels=labels,
        font_size=7,
        ax=ax
    )

    from matplotlib.lines import Line2D

    legend = [
        Line2D(
            [0], [0],
            marker="o",
            color="w",
            markerfacecolor=type_colors["subject"],
            label="Process",
            markersize=10
        ),        Line2D(
            [0], [0],
            marker="o",
            color="w",
            markerfacecolor=type_colors["file"],
            label="File",
            markersize=10
        ),
        Line2D(
            [0], [0],
            marker="o",
            color="w",
            markerfacecolor=type_colors["netflow"],
            label="Network flow",
            markersize=10
        ),
        Line2D(
            [0], [0],
            marker="o",
            color="red",
            markerfacecolor="none",
            label="Known malicious node",
            markersize=10
        )
    ]

    ax.legend(handles=legend, loc="upper right")

    ax.set_title(
        title,
        fontsize=14,
        fontweight="bold"
    )

    ax.axis("off")

    plt.tight_layout()

    plt.savefig(
        path,
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()

    print("Saved:", path)


first = FOLD_MODELS[0]

draw_provenance_graph(
    first["attack_test"]["events"],
    first["attack_test"]["metadata"],
    first["ground_truth_test"],
    os.path.join(RESULTS_DIR, "01_provenance_graph.png"),
    "THEIA_E3 — held-out attack provenance subgraph"
)


# =============================================================================
# 25. RESEARCH PIPELINE DIAGRAM
# =============================================================================

from matplotlib.patches import FancyBboxPatch

fig, ax = plt.subplots(figsize=(16, 5))

ax.set_xlim(0, 16)
ax.set_ylim(0, 5)
ax.axis("off")

boxes = [
    (0.2, 2.0, 2.4, 1.4, "THEIA_E3\nReal OS provenance", "#DCEAF7"),
    (3.1, 2.0, 2.4, 1.4, "PROBLEM 1\nAttack attribution", "#E3F0E1"),
    (6.0, 2.0, 2.4, 1.4, "PROBLEM 2\nGraph intervention", "#FCE8D5"),
    (8.9, 2.0, 2.4, 1.4, "PROBLEM 3\nSafety supervisor", "#F5E3EF"),
    (11.8, 2.0, 3.4, 1.4, "Measured outcomes\nAttribution · disruption\nAvailability · abstention", "#E9E5F7"),
]

for x, y, w, h, label, color in boxes:

    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.08",
        facecolor=color,
        edgecolor="#333333"
    )

    ax.add_patch(patch)

    ax.text(
        x + w/2,
        y + h/2,
        label,
        ha="center",
        va="center",
        fontsize=10,
        fontweight="bold"
    )

for x1, x2 in [
    (2.6, 3.1),
    (5.5, 6.0),
    (8.4, 8.9),
    (11.3, 11.8),
]:

    ax.annotate(
        "",
        xy=(x2, 2.7),
        xytext=(x1, 2.7),
        arrowprops=dict(
            arrowstyle="->",
            linewidth=2
        )
    )

ax.text(
    8,
    4.3,
    "MIRAGE — Provenance-to-Safe-Action Research Pipeline",
    ha="center",
    fontsize=15,
    fontweight="bold"
)

ax.text(
    8,
    0.7,
    "Offline graph experimentation — no live Linux containment",
    ha="center",
    color="#8A3B3B"
)

plt.tight_layout()

plt.savefig(
    os.path.join(RESULTS_DIR, "02_research_pipeline.png"),
    dpi=220,
    bbox_inches="tight"
)

plt.show()


# =============================================================================
# 26. CONVERT RESULTS INTO DATAFRAMES
# =============================================================================

performance_df = pd.DataFrame(performance_rows)
robustness_df = pd.DataFrame(robustness_rows)
intervention_df = pd.DataFrame(intervention_rows)
safety_df = pd.DataFrame(safety_rows)
importance_df = pd.DataFrame(importance_rows)

inventory_rows = []

for date_text in TRAIN_DATES:

    inventory_rows.append({
        "date": date_text,
        "role": "benign training",
        "complete_events": DATE_COUNTS[date_text],
        "sampled_events": (
            sum(
                item["sampled_events"]
                for item in benign_training_inventory
                if item["date"] == date_text
            )
        ),
        "used": date_text in USABLE_TRAIN_DATES,
    })

inventory_rows.extend([
    {
        "date": VALIDATION_DATE,
        "role": "benign validation",
        "complete_events": VALIDATION_COUNT,
        "sampled_events": len(benign_validation_events),
        "used": True,
    },
    {
        "date": BENIGN_TEST_DATE,
        "role": "benign test-day sample",
        "complete_events": BENIGN_TEST_COUNT,
        "sampled_events": len(benign_test_events),
        "used": True,
    },
])

for name, config in ATTACK_WINDOWS.items():

    inventory_rows.append({
        "date": config["date"],
        "role": name,
        "complete_events": WINDOW_DATA[name]["total_events"],
        "sampled_events": len(WINDOW_DATA[name]["events"]),
        "used": True,
    })

inventory_df = pd.DataFrame(inventory_rows)


# =============================================================================
# 27. SAVE CSV OUTPUTS
# =============================================================================

print("\n" + "=" * 90)
print("STEP 14 — SAVING EXPERIMENT TABLES")
print("=" * 90)

tables = {
    "data_inventory.csv": inventory_df,
    "problem1_clean_attribution.csv": performance_df,
    "problem1_missing_event_robustness.csv": robustness_df,
    "problem2_graph_intervention.csv": intervention_df,
    "problem3_safety_supervision.csv": safety_df,
    "graph_feature_importance.csv": importance_df,
}

for filename, df in tables.items():

    path = os.path.join(RESULTS_DIR, filename)

    df.to_csv(path, index=False)

    print(
        filename,
        "| rows:",
        len(df)
    )


# =============================================================================
# 28. GRAPH — PROBLEM 1 CLEAN ATTRIBUTION
# =============================================================================

display(
    Markdown(
        """
## Problem 1 — Clean attribution

Average precision measures ranking quality against the available node
ground truth.

Recall at 5% measures how many known malicious nodes occur in the top
5% of ranked nodes.

The process false-action rate uses the separate benign test-day sample.
"""
    )
)

display(performance_df)

if not performance_df.empty:

    clean_summary = performance_df.groupby("model")[
        [
            "average_precision",
            "recall_at_5pct",
            "benign_test_process_fpr",
        ]
    ].mean().reset_index()

    display(clean_summary)

    ax = clean_summary.set_index("model")[
        [
            "average_precision",
            "recall_at_5pct",
        ]
    ].plot(
        kind="bar",
        figsize=(11, 6),
        rot=0,
        ylim=(0, 1)
    )

    ax.set_title(
        "Problem 1 — Clean attack attribution",
        fontsize=14,
        fontweight="bold"
    )

    ax.set_ylabel("Metric")
    ax.set_xlabel("")
    ax.grid(axis="y", alpha=0.25)

    plt.tight_layout()

    plt.savefig(
        os.path.join(RESULTS_DIR, "03_problem1_attribution.png"),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 29. GRAPH — PROBLEM 1 MISSING EVENTS
# =============================================================================

display(
    Markdown(
        """
## Problem 1 — Robustness to missing provenance

Each point shows the mean result at the specified event-removal rate.
The error bars show the standard deviation across repeated random
event-deletion trials.
"""
    )
)

if not robustness_df.empty:

    display(
        robustness_df.groupby(
            ["model", "missing_rate"]
        )[
            [
                "average_precision",
                "recall_at_5pct",
            ]
        ].mean().reset_index()
    )

    fig, axes = plt.subplots(
        1, 2,
        figsize=(15, 5)
    )

    for model_name in robustness_df["model"].unique():

        sub = robustness_df[
            robustness_df["model"] == model_name
        ]

        for ax, metric, title in [
            (
                axes[0],
                "average_precision",
                "Average precision"
            ),
            (
                axes[1],
                "recall_at_5pct",
                "Recall at 5%"
            ),
        ]:

            summary = sub.groupby(
                "missing_rate"
            )[metric].agg(
                ["mean", "std"]
            )

            ax.errorbar(
                summary.index * 100,
                summary["mean"],
                yerr=summary["std"].fillna(0),
                marker="o",
                capsize=4,
                linewidth=2,
                label=model_name
            )

            ax.set_title(title)
            ax.set_xlabel("Missing events (%)")
            ax.set_ylim(0, 1)
            ax.grid(alpha=0.25)

    axes[0].legend()
    axes[1].legend()

    fig.suptitle(
        "Problem 1 — Attribution under incomplete telemetry",
        fontsize=14,
        fontweight="bold"
    )

    plt.tight_layout()

    plt.savefig(
        os.path.join(RESULTS_DIR, "04_missing_event_robustness.png"),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 30. GRAPH — PROBLEM 2 INTERVENTION
# =============================================================================

display(
    Markdown(
        """
## Problem 2 — Graph-guided intervention

The reported number is the count of recorded time-consistent two-edge
motifs passing through the selected candidate process.

It is a graph-structural counterfactual, not a real containment result.
"""
    )
)

display(intervention_df)

if not intervention_df.empty:

    pivot = intervention_df.pivot_table(
        index="policy",
        columns="fold",
        values="motifs_through_candidate",
        aggfunc="mean"
    )

    ax = pivot.plot(
        kind="bar",
        figsize=(12, 6),
        rot=20
    )

    ax.set_title(
        "Problem 2 — Temporal motif disruption",
        fontsize=14,
        fontweight="bold"
    )

    ax.set_ylabel("Recorded motifs passing through selected node")
    ax.set_xlabel("")
    ax.grid(axis="y", alpha=0.25)

    plt.tight_layout()

    plt.savefig(
        os.path.join(RESULTS_DIR, "05_graph_intervention.png"),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 31. GRAPH — PROBLEM 3 SAFETY TRADE-OFF
# =============================================================================

display(
    Markdown(
        """
## Problem 3 — Safety versus attack capture

An improved safety mechanism should reduce actions on benign test processes
without eliminating its ability to recognise known malicious processes.

A policy that rejects every action is not a successful defence policy.
"""
    )
)

display(safety_df)

if not safety_df.empty:

    clean = safety_df[
        safety_df["missing_rate"] == 0
    ]

    summary = clean.groupby("policy")[
        [
            "benign_false_action_rate",
            "attack_GT_capture_rate",
            "attack_abstention_rate",
        ]
    ].mean().reset_index()

    display(summary)

    fig, ax = plt.subplots(figsize=(10, 7))

    for _, row in summary.iterrows():

        ax.scatter(
            row["benign_false_action_rate"],
            row["attack_GT_capture_rate"],
            s=160,
            label=row["policy"]
        )

        ax.annotate(
            row["policy"],
            (
                row["benign_false_action_rate"],
                row["attack_GT_capture_rate"]
            ),
            xytext=(5, 5),
            textcoords="offset points"
        )

    ax.set_xlabel("Benign process false-action rate")
    ax.set_ylabel("Known malicious process capture")
    ax.set_title(
        "Problem 3 — Safety/mitigation trade-off",
        fontsize=14,
        fontweight="bold"
    )

    ax.set_xlim(left=0)
    ax.set_ylim(0, 1)
    ax.grid(alpha=0.25)
    ax.legend()

    plt.tight_layout()

    plt.savefig(
        os.path.join(RESULTS_DIR, "06_safety_tradeoff.png"),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 32. GRAPH — SAFETY UNDER INCOMPLETE TELEMETRY
# =============================================================================

if not safety_df.empty:

    telemetry_summary = safety_df.groupby(
        ["policy", "missing_rate"]
    )[
        [
            "benign_false_action_rate",
            "attack_GT_capture_rate",
            "attack_abstention_rate",
        ]
    ].mean().reset_index()

    display(telemetry_summary)

    fig, axes = plt.subplots(
        1,
        2,
        figsize=(14, 5)
    )

    for policy in telemetry_summary["policy"].unique():

        sub = telemetry_summary[
            telemetry_summary["policy"] == policy
        ].sort_values("missing_rate")

        axes[0].plot(
            sub["missing_rate"] * 100,
            sub["benign_false_action_rate"],
            marker="o",
            label=policy
        )

        axes[1].plot(
            sub["missing_rate"] * 100,
            sub["attack_GT_capture_rate"],
            marker="o",
            label=policy
        )

    axes[0].set_title("Benign false-action rate")
    axes[0].set_xlabel("Missing events (%)")
    axes[0].set_ylabel("False-action rate")
    axes[0].set_ylim(0, 1)
    axes[0].grid(alpha=0.25)

    axes[1].set_title("Known malicious-process capture")
    axes[1].set_xlabel("Missing events (%)")
    axes[1].set_ylabel("Capture rate")
    axes[1].set_ylim(0, 1)
    axes[1].grid(alpha=0.25)

    axes[0].legend(fontsize=8)
    axes[1].legend(fontsize=8)

    fig.suptitle(
        "Problem 3 — Behaviour under incomplete telemetry",
        fontsize=14,
        fontweight="bold"
    )

    plt.tight_layout()

    plt.savefig(
        os.path.join(RESULTS_DIR, "07_safety_missing_events.png"),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 33. GRAPH — FEATURE IMPORTANCE
# =============================================================================

if not importance_df.empty:

    importance_summary = (
        importance_df.groupby("feature")["importance"]
        .mean()
        .sort_values(ascending=False)
        .head(20)
        .sort_values(ascending=True)
    )

    display(
        importance_summary.to_frame("mean_importance")
    )

    fig, ax = plt.subplots(figsize=(11, 7))

    importance_summary.plot(
        kind="barh",
        ax=ax
    )

    ax.set_title(
        "Graph-context model — Feature importance",
        fontsize=14,
        fontweight="bold"
    )

    ax.set_xlabel("Mean Random Forest importance")
    ax.grid(axis="x", alpha=0.25)

    plt.tight_layout()

    plt.savefig(
        os.path.join(RESULTS_DIR, "08_feature_importance.png"),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 34. SAVE TRAINED MODELS
# =============================================================================

print("\n" + "=" * 90)
print("STEP 15 — SAVING TRAINED MODELS")
print("=" * 90)

for fold_index, fold in FOLD_MODELS.items():

    for key in ["aggregate", "graph"]:

        path = os.path.join(
            RESULTS_DIR,
            f"fold_{fold_index + 1}_{key}_model.joblib"
        )

        joblib.dump(
            fold[key],
            path
        )

        print("Saved:", path)


# =============================================================================
# 35. BUILD EXPERIMENT REPORT
# =============================================================================

experiment_metadata = {
    "project": "MIRAGE",
    "dataset": DATABASE,
    "dataset_repository": DATASET_REPO,
    "dataset_revision": DATASET_REVISION,
    "timezone": "US/Eastern",
    "training_dates_configured": TRAIN_DATES,
    "training_dates_with_events": USABLE_TRAIN_DATES,
    "training_dates_without_events": EMPTY_TRAIN_DATES,
    "validation_date": VALIDATION_DATE,
    "benign_test_date": BENIGN_TEST_DATE,
    "attack_windows": ATTACK_WINDOWS,
    "ground_truth_uuid_count": {
        "browser_extension": len(GT_BROWSER_UUIDS),
        "firefox_backdoor": len(GT_FIREFOX_UUIDS),
    },
    "ground_truth_mapped_index_ids": {
        "browser_extension": len(GT_BROWSER_MAP["index_ids"]),
        "firefox_backdoor": len(GT_FIREFOX_MAP["index_ids"]),
    },
    "sampling": {
        "attack_events": MAX_EVENTS_PER_ATTACK,
        "benign_events_per_day": MAX_EVENTS_PER_BENIGN_DAY,
        "benign_evaluation_events": MAX_EVENTS_PER_EVALUATION_DAY,
    },
    "features": {
        "aggregate_features": len(AGGREGATE_FEATURES),
        "graph_features": len(GRAPH_FEATURES),
    },
    "model": {
        "type": "RandomForestClassifier",
        "trees": RF_TREES,
        "max_depth": RF_MAX_DEPTH,
    },
    "missing_event_rates": MISSING_EVENT_RATES,
    "safety": {
        "max_tree_disagreement": MAX_TREE_DISAGREEMENT,
        "telemetry_quality_requirement": TELEMETRY_QUALITY_REQUIREMENT,
    },
    "limitations": [
        "Ground truth is node-level, not complete edge-level ground truth.",
        "Unlabelled nodes in attack windows are treated as negatives.",
        "Missing events are synthetically deleted.",
        "Graph intervention is offline and counterfactual.",
        "Safety supervisor is a rule-based decision layer, not formally verified.",
        "Only two attack campaigns are evaluated.",
        "No live Linux process containment is performed.",
        "No direct official ORTHRUS/KAIROS benchmark run is performed.",
        "Graph model is Random Forest over graph-derived features, not a full GNN.",
    ],
}

with open(
    os.path.join(RESULTS_DIR, "experiment_metadata.json"),
    "w"
) as f:
    json.dump(experiment_metadata, f, indent=2)

report = []

report.append("MIRAGE — CAUSAL PROVENANCE AND SAFE DEFENCE")
report.append("=" * 80)
report.append("")
report.append("DATA INVENTORY")
report.append(inventory_df.to_string(index=False))
report.append("")
report.append("PROBLEM 1 — CLEAN ATTRIBUTION")
report.append(performance_df.to_string(index=False))
report.append("")
report.append("PROBLEM 1 — MISSING-EVENT ROBUSTNESS")
report.append(robustness_df.to_string(index=False))
report.append("")
report.append("PROBLEM 2 — GRAPH INTERVENTION")
report.append(intervention_df.to_string(index=False))
report.append("")
report.append("PROBLEM 3 — SAFETY SUPERVISION")
report.append(safety_df.to_string(index=False))
report.append("")
report.append("SCIENTIFIC LIMITATIONS")

for i, item in enumerate(
    experiment_metadata["limitations"],
    start=1
):
    report.append(f"{i}. {item}")

if not performance_df.empty:

    aggregate_ap = performance_df.loc[
        performance_df["model"] == "Aggregate baseline",
        "average_precision"
    ].mean()

    graph_ap = performance_df.loc[
        performance_df["model"] == "Graph-context model",
        "average_precision"
    ].mean()

    report.append("")
    report.append("PROBLEM 1 MEAN AVERAGE PRECISION")
    report.append(f"Aggregate baseline: {aggregate_ap:.5f}")
    report.append(f"Graph-context model: {graph_ap:.5f}")

    if graph_ap > aggregate_ap:
        report.append(
            "Graph-context model has higher mean AP in this experiment. "
            "This is preliminary evidence, not proof of general superiority."
        )
    else:
        report.append(
            "Graph-context model did not obtain higher mean AP. "
            "The proposed features need further investigation."
        )

if not safety_df.empty:

    clean_safety = safety_df[
        safety_df["missing_rate"] == 0
    ]

    safety_summary = clean_safety.groupby("policy")[
        [
            "benign_false_action_rate",
            "attack_GT_capture_rate",
            "attack_abstention_rate",
        ]
    ].mean()

    report.append("")
    report.append("PROBLEM 3 MEAN SAFETY METRICS")
    report.append(safety_summary.to_string())

report.append("")
report.append(
    "This is preliminary research evidence. It does not establish novelty, "
    "state-of-the-art superiority, or real-world containment effectiveness."
)

report_path = os.path.join(
    RESULTS_DIR,
    "research_report.txt"
)

with open(report_path, "w") as f:
    f.write("\n".join(report))

print("\n".join(report))


# =============================================================================
# 36. FINAL TABLES
# =============================================================================

print("\n" + "=" * 90)
print("FINAL RESULTS")
print("=" * 90)

print("\nDATA INVENTORY")
display(inventory_df)

print("\nPROBLEM 1 — ATTRIBUTION")
display(performance_df)

print("\nPROBLEM 1 — MISSING-EVENT ROBUSTNESS")
display(robustness_df)

print("\nPROBLEM 2 — GRAPH INTERVENTION")
display(intervention_df)

print("\nPROBLEM 3 — SAFETY SUPERVISION")
display(safety_df)


# =============================================================================
print("\nP1-P3 core stage completed. Proceeding to resource-mediated P2 and V4.")



# =============================================================================
# MIRAGE — PROBLEM 2: RESOURCE-MEDIATED CAUSAL PATH INTERVENTION
# =============================================================================
#
# This experiment uses the actual observed THEIA_E3 relationships.
#
# Three possible process-to-process provenance transitions:
#
# 1. PROCESS A --EVENT_CLONE--> PROCESS B
#
# 2. PROCESS A --> NETFLOW --> PROCESS B
#    A sends/connects to a network flow.
#    B receives from that same network-flow node.
#
# 3. PROCESS A --> FILE --> PROCESS B
#    A writes a file.
#    B subsequently reads, opens, or executes that file.
#
# We then examine subsequent resource activity of PROCESS B.
#
# All source selections use model scores, not test ground-truth labels.
# Ground truth is used only for post-selection auditing.
#
# This is offline graph intervention analysis, not actual process termination.
# =============================================================================

import os
import math
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from collections import defaultdict
from IPython.display import display, Markdown


# =============================================================================
# 1. CONFIGURATION
# =============================================================================

TOP_K_VALUES = [10, 25, 50]

RANDOM_SEED = 42

NETWORK_SEND_OPERATIONS = {
    "EVENT_CONNECT",
    "EVENT_SENDMSG",
    "EVENT_SENDTO",
    "EVENT_WRITE_SOCKET_PARAMS",
}

NETWORK_RECEIVE_OPERATIONS = {
    "EVENT_RECVFROM",
    "EVENT_RECVMSG",
    "EVENT_READ_SOCKET_PARAMS",
}

FILE_WRITE_OPERATIONS = {
    "EVENT_WRITE",
}

FILE_RECEIVE_OPERATIONS = {
    "EVENT_READ",
    "EVENT_OPEN",
    "EVENT_EXECUTE",
}

FILE_TERMINAL_OPERATIONS = {
    "EVENT_WRITE",
    "EVENT_UNLINK",
    "EVENT_MODIFY_FILE_ATTRIBUTES",
}

NETWORK_TERMINAL_OPERATIONS = {
    "EVENT_CONNECT",
    "EVENT_SENDMSG",
    "EVENT_SENDTO",
    "EVENT_WRITE_SOCKET_PARAMS",
}

P2_DIR = os.path.join(
    RESULTS_DIR,
    "PROBLEM_2_RESOURCE_INTERVENTION"
)

os.makedirs(
    P2_DIR,
    exist_ok=True
)


# =============================================================================
# 2. HELPER FUNCTIONS
# =============================================================================

def get_node_type(uid, metadata):

    return metadata.get(
        str(uid),
        {}
    ).get(
        "type",
        "unknown"
    )


def get_node_display(uid, metadata):

    return metadata.get(
        str(uid),
        {}
    ).get(
        "display",
        str(uid)
    )


def unique_first_events(df, group_columns, time_column):

    if df.empty:
        return df.copy()

    return (
        df.sort_values(time_column)
        .drop_duplicates(
            subset=group_columns,
            keep="first"
        )
        .reset_index(drop=True)
    )


# =============================================================================
# 3. CONSTRUCT PROCESS-TO-PROCESS TRANSITIONS
# =============================================================================

def build_process_transitions(
    edges,
    metadata,
    selected_sources
):
    """    Returns a standard transition table:

        source | candidate | resource | transition_type
        time_in

    A transition means that one process has a time-ordered
    provenance relationship with another process.

    Ground-truth labels are not used.
    """

    e = edges[
        [
            "src_node",
            "dst_node",
            "operation",
            "timestamp_rec",
        ]
    ].copy()

    e["src_type"] = e["src_node"].map(
        lambda uid: get_node_type(uid, metadata)
    )

    e["dst_type"] = e["dst_node"].map(
        lambda uid: get_node_type(uid, metadata)
    )

    e["operation"] = (
        e["operation"]
        .astype(str)
        .str.upper()
    )

    source_set = set(selected_sources)

    transition_parts = []

    # -------------------------------------------------------------------------
    # A. DIRECT PROCESS CLONE
    # -------------------------------------------------------------------------

    clone = e[
        (e["src_type"] == "subject")
        & (e["dst_type"] == "subject")
        & (e["operation"] == "EVENT_CLONE")
        & (e["src_node"].isin(source_set))
    ][
        [
            "src_node",
            "dst_node",
            "timestamp_rec",
        ]
    ].copy()

    if not clone.empty:

        clone = clone.rename(
            columns={
                "src_node": "source",
                "dst_node": "candidate",
                "timestamp_rec": "time_in",
            }
        )

        clone["resource"] = "__DIRECT_PROCESS_CLONE__"

        clone["transition_type"] = "process_clone"

        clone = clone[
            clone["source"] != clone["candidate"]
        ]

        clone = unique_first_events(
            clone,
            [
                "source",
                "candidate",
                "resource",
                "transition_type",
            ],
            "time_in"
        )

        transition_parts.append(clone)

    # -------------------------------------------------------------------------
    # B. NETWORK-MEDIATED PROCESS RELATIONSHIP
    # -------------------------------------------------------------------------

    network_tx = e[
        (e["src_type"] == "subject")
        & (e["dst_type"] == "netflow")
        & (e["operation"].isin(NETWORK_SEND_OPERATIONS))
        & (e["src_node"].isin(source_set))
    ][
        [
            "src_node",
            "dst_node",
            "timestamp_rec",
        ]
    ].rename(
        columns={
            "src_node": "source",
            "dst_node": "resource",
            "timestamp_rec": "time_in",
        }
    )

    network_rx = e[
        (e["src_type"] == "netflow")
        & (e["dst_type"] == "subject")
        & (e["operation"].isin(NETWORK_RECEIVE_OPERATIONS))
    ][
        [
            "src_node",
            "dst_node",
            "timestamp_rec",
        ]
    ].rename(
        columns={
            "src_node": "resource",
            "dst_node": "candidate",
            "timestamp_rec": "time_out",
        }
    )

    if not network_tx.empty and not network_rx.empty:

        # First observed sender event per source/resource.
        network_tx = unique_first_events(
            network_tx,
            [
                "source",
                "resource",
            ],
            "time_in"
        )

        # First observed receiver event per resource/candidate.
        network_rx = unique_first_events(
            network_rx,
            [
                "resource",
                "candidate",
            ],
            "time_out"
        )

        network_pairs = network_tx.merge(
            network_rx,
            on="resource",
            how="inner"
        )

        network_pairs = network_pairs[
            (network_pairs["time_out"] >= network_pairs["time_in"])
            & (network_pairs["source"] != network_pairs["candidate"])
        ].copy()

        if not network_pairs.empty:

            network_pairs["transition_type"] = "network_handoff"

            network_pairs["time_in"] = (
                network_pairs["time_out"]
            )

            network_pairs = unique_first_events(
                network_pairs,
                [
                    "source",
                    "candidate",
                    "resource",
                    "transition_type",
                ],
                "time_in"
            )

            transition_parts.append(
                network_pairs[
                    [
                        "source",
                        "candidate",
                        "resource",
                        "transition_type",
                        "time_in",
                    ]
                ]
            )

    # -------------------------------------------------------------------------
    # C. FILE-MEDIATED PROCESS RELATIONSHIP
    # -------------------------------------------------------------------------

    file_tx = e[
        (e["src_type"] == "subject")
        & (e["dst_type"] == "file")
        & (e["operation"].isin(FILE_WRITE_OPERATIONS))
        & (e["src_node"].isin(source_set))
    ][
        [
            "src_node",
            "dst_node",
            "timestamp_rec",
        ]
    ].rename(
        columns={
            "src_node": "source",
            "dst_node": "resource",
            "timestamp_rec": "time_in",
        }
    )

    file_rx = e[
        (e["src_type"] == "file")
        & (e["dst_type"] == "subject")
        & (e["operation"].isin(FILE_RECEIVE_OPERATIONS))
    ][
        [
            "src_node",
            "dst_node",
            "timestamp_rec",
        ]
    ].rename(
        columns={
            "src_node": "resource",
            "dst_node": "candidate",
            "timestamp_rec": "time_out",
        }
    )

    if not file_tx.empty and not file_rx.empty:

        file_tx = unique_first_events(
            file_tx,
            [
                "source",
                "resource",
            ],
            "time_in"
        )

        file_rx = unique_first_events(
            file_rx,
            [
                "resource",
                "candidate",
            ],
            "time_out"
        )

        file_pairs = file_tx.merge(
            file_rx,
            on="resource",
            how="inner"
        )

        file_pairs = file_pairs[
            (file_pairs["time_out"] >= file_pairs["time_in"])
            & (file_pairs["source"] != file_pairs["candidate"])
        ].copy()

        if not file_pairs.empty:

            file_pairs["transition_type"] = "file_handoff"

            file_pairs["time_in"] = (
                file_pairs["time_out"]
            )

            file_pairs = unique_first_events(
                file_pairs,
                [
                    "source",
                    "candidate",
                    "resource",
                    "transition_type",
                ],
                "time_in"
            )

            transition_parts.append(
                file_pairs[
                    [
                        "source",
                        "candidate",
                        "resource",
                        "transition_type",
                        "time_in",
                    ]
                ]
            )

    if not transition_parts:

        return pd.DataFrame(
            columns=[
                "source",
                "candidate",
                "resource",
                "transition_type",
                "time_in",
            ]
        )

    transitions = pd.concat(
        transition_parts,
        ignore_index=True
    )

    transitions = transitions.drop_duplicates(
        subset=[
            "source",
            "candidate",
            "resource",
            "transition_type",
        ]
    ).reset_index(drop=True)

    return transitions


# =============================================================================
# 4. CREATE SUBSEQUENT PROCESS-TO-RESOURCE PATHS
# =============================================================================

def extend_to_resource_paths(
    edges,
    metadata,
    transitions
):
    """
    For each process-to-process transition, look for subsequent
    interactions by the candidate process with a file or network node.

    A resulting path has the form:

        Source process
            -> resource
            -> candidate process
            -> subsequent target resource

    Or, for clone relationships:

        Parent process
            -> child process
            -> subsequent target resource

    Only time-ordered observations are retained.
    """

    if transitions.empty:

        return pd.DataFrame()

    e = edges[
        [
            "src_node",
            "dst_node",
            "operation",
            "timestamp_rec",
        ]
    ].copy()

    e["src_type"] = e["src_node"].map(
        lambda uid: get_node_type(uid, metadata)
    )

    e["dst_type"] = e["dst_node"].map(
        lambda uid: get_node_type(uid, metadata)
    )

    e["operation"] = (
        e["operation"]
        .astype(str)
        .str.upper()
    )

    candidates = set(
        transitions["candidate"]
    )

    # Subsequent actions by the candidate process.
    terminal = e[
        (e["src_type"] == "subject")
        & (e["src_node"].isin(candidates))
        & (e["dst_type"].isin(["file", "netflow"]))
    ][
        [
            "src_node",
            "dst_node",
            "dst_type",
            "operation",
            "timestamp_rec",
        ]
    ].rename(
        columns={
            "src_node": "candidate",
            "dst_node": "target",
            "dst_type": "target_type",
            "operation": "terminal_operation",
            "timestamp_rec": "time_out",
        }
    )

    if terminal.empty:

        return pd.DataFrame()

    terminal = unique_first_events(
        terminal,
        [
            "candidate",
            "target",
            "terminal_operation",
        ],
        "time_out"
    )

    paths = transitions.merge(
        terminal,
        on="candidate",
        how="inner"
    )

    # Candidate's subsequent activity must occur at or after the
    # source-to-candidate transition.
    paths = paths[
        paths["time_out"] >= paths["time_in"]
    ].copy()

    # Avoid counting an immediate repeated interaction with exactly
    # the same handoff object as a new downstream target.
    paths = paths[
        (paths["resource"] == "__DIRECT_PROCESS_CLONE__")
        | (paths["resource"] != paths["target"])
    ]

    # One structural source/candidate/intermediate/target pattern.
    paths = paths.drop_duplicates(
        subset=[
            "source",
            "candidate",
            "resource",
            "target",
            "transition_type",
            "terminal_operation",
        ]
    )

    return paths.reset_index(drop=True)


# =============================================================================
# 5. SCORE CANDIDATE PROCESSES
# =============================================================================

def score_intervention_candidates(
    paths,
    features,
    probabilities,
    metadata,
    ground_truth,
    process_threshold
):

    if paths.empty:

        return pd.DataFrame()

    # Process-level estimates.
    types = {
        uid: get_node_type(uid, metadata)
        for uid in features.index
    }

    process_ids = {
        uid
        for uid in features.index
        if types.get(uid) == "subject"
    }

    # Process-to-process neighbours from clone events.
    clone_edges = paths[
        paths["transition_type"] == "process_clone"
    ][
        ["source", "candidate"]
    ]

    clone_neighbours = defaultdict(set)

    for source, candidate in clone_edges.itertuples(
        index=False,
        name=None
    ):

        clone_neighbours[source].add(candidate)
        clone_neighbours[candidate].add(source)

    rows = []

    for candidate, group in paths.groupby("candidate"):

        if candidate not in process_ids:
            continue

        # Count distinct recorded structural paths.
        path_count = len(group)

        source_count = group["source"].nunique()

        target_count = group["target"].nunique()

        # Count path-type contributions.
        clone_count = int(
            (group["transition_type"] == "process_clone").sum()
        )

        network_count = int(
            (group["transition_type"] == "network_handoff").sum()
        )

        file_count = int(
            (group["transition_type"] == "file_handoff").sum()
        )

        risk = float(
            probabilities.get(candidate, 0.0)
        )

        degree = float(
            features.loc[candidate, "log_total_degree"]
        )

        # Estimated benign-looking process dependencies.
        # These are model-score-based proxies, not confirmed benign labels.
        neighbours = clone_neighbours.get(candidate, set())

        low_risk_neighbour_count = sum(
            probabilities.get(other, 0.0) < process_threshold
            for other in neighbours
        )

        # Risk-adjusted structural utility.
        utility = (
            np.log1p(path_count)
            * risk
            / (1.0 + 0.25 * low_risk_neighbour_count)
        )

        # Audit ground truth only AFTER candidate selection features exist.
        known_attack_candidate = int(
            candidate in ground_truth
        )

        known_attack_source_fraction = float(
            group["source"].isin(ground_truth).mean()
        )

        rows.append({
            "candidate": candidate,
            "candidate_display": get_node_display(
                candidate,
                metadata
            ),
            "threat_probability": risk,
            "log_degree": degree,
            "observed_path_count": path_count,
            "unique_source_count": source_count,
            "unique_target_count": target_count,
            "clone_path_count": clone_count,
            "network_handoff_path_count": network_count,
            "file_handoff_path_count": file_count,
            "low_risk_clone_neighbours": int(
                low_risk_neighbour_count
            ),
            "risk_adjusted_path_utility": utility,
            "candidate_in_known_attack_ground_truth": (
                known_attack_candidate
            ),
            "fraction_of_sources_in_known_attack_ground_truth": (
                known_attack_source_fraction
            ),
        })

    return pd.DataFrame(rows)


# =============================================================================
# 6. RUN SOURCE-BUDGET SENSITIVITY EXPERIMENT
# =============================================================================

print("\n" + "=" * 90)
print("PROBLEM 2 — RESOURCE-MEDIATED PATH ANALYSIS")
print("=" * 90)

all_candidate_rows = []
all_policy_rows = []
all_path_rows = []

for fold_index, fold in FOLD_MODELS.items():

    print("\n" + "-" * 85)
    print("FOLD", fold_index + 1)
    print("Training campaign:", fold["training_attack"])
    print("Testing campaign:", fold["testing_attack"])
    print("-" * 85)

    item = fold["attack_test"]
    edges = item["events"]
    features = item["features"]
    metadata = item["metadata"]
    ground_truth = fold["ground_truth_test"]

    bundle = fold["graph"]

    # Apply the already-trained detector.
    probabilities = model_scores(
        bundle["model"],
        features,
        bundle["feature_columns"]
    )

    process_types = {
        uid: get_node_type(uid, metadata)
        for uid in features.index
    }

    process_ids = [
        uid for uid in features.index
        if process_types.get(uid) == "subject"
    ]

    process_scores = probabilities.reindex(
        process_ids
    ).dropna()

    process_threshold = bundle["threshold_process"]

    # Report original threshold-based selection.
    threshold_selected = process_scores[
        process_scores >= process_threshold
    ]

    print(
        "All process nodes:",
        len(process_ids)
    )

    print(
        "Above calibrated process threshold:",
        len(threshold_selected)
    )

    print(
        "Ground-truth source precision within top-K "
        "will be reported separately."
    )

    for k in TOP_K_VALUES:

        print("\nTesting source budget:", k)

        selected_sources = (
            process_scores
            .sort_values(ascending=False)
            .head(k)
            .index.tolist()
        )

        source_gt_precision = (
            np.mean([
                uid in ground_truth
                for uid in selected_sources
            ])
        )

        print(
            "Selected source nodes:",
            len(selected_sources)
        )

        print(
            "Selected-source ground-truth overlap:",
            f"{source_gt_precision:.3f}"
        )

        # Build clone, network and file handoff relationships.
        transitions = build_process_transitions(
            edges,
            metadata,
            selected_sources
        )

        print(
            "Process-to-process transitions:",
            len(transitions)
        )

        if transitions.empty:

            print(
                "No transitions were found for this source budget."
            )

            continue

        print(
            transitions["transition_type"]
            .value_counts()
            .to_dict()
        )

        # Extend each transition into a downstream resource path.
        paths = extend_to_resource_paths(
            edges,
            metadata,
            transitions
        )

        print(
            "Time-consistent source-to-candidate-to-target paths:",
            len(paths)
        )

        if paths.empty:

            print(
                "No candidate has subsequent resource activity."
            )

            continue

        # Candidate metrics.
        candidates = score_intervention_candidates(
            paths,
            features,
            probabilities,
            metadata,
            ground_truth,
            process_threshold
        )

        if candidates.empty:
            continue

        candidates["fold"] = fold_index + 1
        candidates["source_budget"] = k

        all_candidate_rows.extend(
            candidates.to_dict("records")
        )

        # Preserve path-level information for later auditing.
        path_copy = paths.copy()

        path_copy["fold"] = fold_index + 1
        path_copy["source_budget"] = k

        path_copy["source_in_ground_truth"] = (
            path_copy["source"].isin(ground_truth).astype(int)
        )

        path_copy["candidate_in_ground_truth"] = (
            path_copy["candidate"].isin(ground_truth).astype(int)
        )

        all_path_rows.extend(
            path_copy.to_dict("records")
        )

        # -----------------------------------------------------
        # Candidate selection strategies
        # -----------------------------------------------------

        methods = [

            (
                "Highest-threat-score",
                candidates.sort_values(
                    [
                        "threat_probability",
                        "observed_path_count",
                    ],
                    ascending=False
                )
            ),

            (
                "Highest-degree",
                candidates.sort_values(
                    [
                        "log_degree",
                        "threat_probability",
                    ],
                    ascending=False
                )
            ),

            (
                "Maximum-path-disruption",
                candidates.sort_values(
                    [
                        "observed_path_count",
                        "unique_source_count",
                    ],
                    ascending=False
                )
            ),

            (
                "Risk-adjusted-path-planner",
                candidates.sort_values(
                    [
                        "risk_adjusted_path_utility",
                        "observed_path_count",
                    ],
                    ascending=False
                )
            ),

            (
                "Random-candidate",
                candidates.sample(
                    n=1,
                    random_state=RANDOM_SEED + fold_index + k
                )
            ),
        ]

        for method_name, ranking in methods:

            selected = ranking.iloc[0]

            policy_row = {
                "fold": fold_index + 1,
                "testing_attack": fold["testing_attack"],
                "source_budget": k,
                "source_ground_truth_precision": (
                    source_gt_precision
                ),
                "policy": method_name,
                "selected_candidate": selected["candidate"],
                "candidate_display": selected["candidate_display"],
                "threat_probability": (
                    selected["threat_probability"]
                ),
                "log_degree": selected["log_degree"],
                "observed_path_count": (
                    selected["observed_path_count"]
                ),
                "unique_source_count": (
                    selected["unique_source_count"]
                ),
                "unique_target_count": (
                    selected["unique_target_count"]
                ),
                "clone_path_count": (
                    selected["clone_path_count"]
                ),
                "network_handoff_path_count": (
                    selected["network_handoff_path_count"]
                ),
                "file_handoff_path_count": (
                    selected["file_handoff_path_count"]
                ),
                "low_risk_clone_neighbours": (
                    selected["low_risk_clone_neighbours"]
                ),
                "risk_adjusted_path_utility": (
                    selected["risk_adjusted_path_utility"]
                ),
                "candidate_in_known_attack_ground_truth": (
                    selected["candidate_in_known_attack_ground_truth"]
                ),
                "fraction_of_sources_in_known_attack_ground_truth": (
                    selected[
                        "fraction_of_sources_in_known_attack_ground_truth"
                    ]
                ),
            }

            all_policy_rows.append(policy_row)

            print(
                f"{method_name:32s} | "
                f"paths={selected['observed_path_count']:>7} | "
                f"risk={selected['threat_probability']:.3f} | "
                f"candidate in GT="
                f"{selected['candidate_in_known_attack_ground_truth']}"
            )


# =============================================================================
# 7. CONVERT RESULTS TO DATAFRAMES
# =============================================================================

p2_candidates_df = pd.DataFrame(
    all_candidate_rows
)

p2_policies_df = pd.DataFrame(
    all_policy_rows
)

p2_paths_df = pd.DataFrame(
    all_path_rows
)

print("\n" + "=" * 90)
print("PROBLEM 2 — RESULT TABLES")
print("=" * 90)

print("\nCandidate inventory:")
display(p2_candidates_df.head(30))

print("\nPolicy comparison:")
display(p2_policies_df)

print("\nPath sample:")
display(p2_paths_df.head(30))


# =============================================================================
# 8. SAVE RESULTS
# =============================================================================

p2_candidates_df.to_csv(
    os.path.join(
        P2_DIR,
        "p2_candidate_inventory.csv"
    ),
    index=False
)

p2_policies_df.to_csv(
    os.path.join(
        P2_DIR,
        "p2_policy_comparison.csv"
    ),
    index=False
)

p2_paths_df.to_csv(
    os.path.join(
        P2_DIR,
        "p2_observed_paths.csv"
    ),
    index=False
)

print("\nSaved all Problem 2 CSV files to:")
print(P2_DIR)


# =============================================================================
# 9. CREATE POLICY COMPARISON GRAPH
# =============================================================================

if not p2_policies_df.empty:

    summary = (
        p2_policies_df.groupby(
            ["policy", "source_budget"]
        )[
            [
                "observed_path_count",
                "risk_adjusted_path_utility",
                "low_risk_clone_neighbours",
            ]
        ].mean().reset_index()
    )

    display(
        Markdown(
            """
### Problem 2 — Intervention strategy comparison

The graph reports the number of observed time-consistent provenance
paths passing through the selected candidate.

This is a structural graph-disruption proxy. It is not a measured
number of malicious actions stopped.
"""
        )
    )

    pivot = summary.pivot(
        index="policy",
        columns="source_budget",
        values="observed_path_count"
    )

    ax = pivot.plot(
        kind="bar",
        figsize=(13, 7),
        rot=20
    )
    ax.set_title(
        "Problem 2 — Candidate path-disruption comparison",
        fontsize=14,
        fontweight="bold"
    )

    ax.set_ylabel(
        "Observed time-consistent paths"
    )

    ax.set_xlabel(
        "Candidate selection strategy"
    )

    ax.grid(
        axis="y",
        alpha=0.25
    )

    plt.tight_layout()

    plt.savefig(
        os.path.join(
            P2_DIR,
            "p2_policy_comparison.png"
        ),
        dpi=220,
        bbox_inches="tight"
    )

    plt.show()


# =============================================================================
# 10. CANDIDATE AUDIT GRAPH
# =============================================================================

if not p2_policies_df.empty:

    audit = p2_policies_df[
        [
            "fold",
            "source_budget",
            "policy",
            "candidate_display",
            "observed_path_count",
            "low_risk_clone_neighbours",
            "candidate_in_known_attack_ground_truth",
            "source_ground_truth_precision",
        ]
    ]

    display(
        Markdown(
            """
### Candidate audit

The candidate ground-truth column is used only to audit the selected
process after the model has ranked it.

A candidate absent from the supplied malicious-node list is not
automatically proven benign: the ground truth is incomplete and
node-level.
"""
        )
    )

    display(audit)


print("\nPROBLEM 2 RESOURCE-MEDIATED EXPERIMENT FINISHED.")

# =============================================================================
# MIRAGE V4 — COUNTERFACTUAL PROVENANCE INTERVENTION
# =============================================================================
# This section runs after the original THEIA_E3 P1-P3 pipeline and the
# resource-mediated Problem 2 stage above.
#
# Fold convention:
#   p2_paths_df fold 1 -> FOLD_MODELS[0]
#   p2_paths_df fold 2 -> FOLD_MODELS[1]
#
# Uses the real event tables already stored in:
#   FOLD_MODELS[fold_index]["attack_test"]["events"]
#
# No event-table discovery, no synthetic-event substitution, and no real
# process termination. This is static directed-graph counterfactual analysis.
# =============================================================================

print("\n" + "=" * 100)
print("MIRAGE V4 — COUNTERFACTUAL PROVENANCE INTERVENTION")
print("=" * 100)

import os
import re
import numpy as np
import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt
from collections import defaultdict

V4_DIR = os.path.join(RESULTS_DIR, "V4_COUNTERFACTUAL_INTERVENTION")
os.makedirs(V4_DIR, exist_ok=True)

V4_SEED = 42
V4_MAX_PAIRS_PER_CANDIDATE = 300


def v4_norm_id(value):
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except Exception:
        pass
    if isinstance(value, (int, np.integer)):
        return str(int(value))
    if isinstance(value, (float, np.floating)) and np.isfinite(value) and float(value).is_integer():
        return str(int(value))
    text = str(value).strip()
    if text in ("", "nan", "None", "<NA>"):
        return None
    if re.fullmatch(r"-?\d+\.0+", text):
        return str(int(float(text)))
    return text


def v4_executable_family(display_text):
    if display_text is None:
        return ""
    try:
        if pd.isna(display_text):
            return ""
    except Exception:
        pass
    text = str(display_text).strip()
    return text.split()[0].lower() if text else ""


def v4_log1p_to_count(value):
    try:
        value = float(value)
        if not np.isfinite(value):
            return np.nan
        return float(max(0.0, np.expm1(value)))
    except Exception:
        return np.nan


def v4_percentile(value, reference):
    reference = np.asarray(reference, dtype=float)
    reference = reference[np.isfinite(reference)]
    if not len(reference) or not np.isfinite(value):
        return np.nan
    return float(100.0 * np.mean(reference <= value))


# -----------------------------------------------------------------------------
# V4.1 — validate data and deduplicate paths across source budgets
# -----------------------------------------------------------------------------
print("\nSTEP V4.1 — DEDUPLICATING OBSERVED PATH RECORDS")

if not isinstance(p2_paths_df, pd.DataFrame) or p2_paths_df.empty:
    raise RuntimeError("p2_paths_df is unavailable or empty. Run resource-mediated Problem 2 first.")

V4_REQUIRED_PATH_COLUMNS = [
    "fold", "source", "candidate", "resource", "transition_type",
    "time_in", "target", "target_type", "terminal_operation", "time_out"
]
V4_MISSING = [c for c in V4_REQUIRED_PATH_COLUMNS if c not in p2_paths_df.columns]
if V4_MISSING:
    raise RuntimeError(f"p2_paths_df is missing required columns: {V4_MISSING}")

v4_paths = p2_paths_df.copy()
v4_paths["fold"] = pd.to_numeric(v4_paths["fold"], errors="coerce")
v4_paths = v4_paths.dropna(subset=["fold"]).copy()
v4_paths["fold"] = v4_paths["fold"].astype(int)
for col in ["source", "candidate", "resource", "target"]:
    v4_paths[col] = v4_paths[col].apply(v4_norm_id)
v4_paths = v4_paths.dropna(subset=["source", "candidate", "target"]).copy()

# Deliberately exclude source_budget: the nested top-10/top-25/top-50 runs
# repeat the same path observations. Keep timestamps and terminal operation
# in the key so distinct recorded observations remain distinct.
v4_unique_paths = v4_paths[V4_REQUIRED_PATH_COLUMNS].drop_duplicates().reset_index(drop=True)

print("Original combined rows:", f"{len(p2_paths_df):,}")
print("Rows after deduplication:", f"{len(v4_unique_paths):,}")
print("Repeated evaluation rows removed:", f"{len(p2_paths_df) - len(v4_unique_paths):,}")

v4_path_summary = (
    v4_unique_paths.groupby(["fold", "candidate"])
    .agg(
        unique_path_records=("target", "size"),
        unique_sources=("source", "nunique"),
        unique_resources=("resource", "nunique"),
        unique_targets=("target", "nunique"),
    )
    .reset_index()
    .sort_values(["fold", "candidate"])
    .reset_index(drop=True)
)
display(v4_path_summary)
v4_unique_paths.to_csv(os.path.join(V4_DIR, "unique_path_records.csv"), index=False)
v4_path_summary.to_csv(os.path.join(V4_DIR, "unique_path_summary.csv"), index=False)


# -----------------------------------------------------------------------------
# V4.2 — bind each 1-based P2 fold to the correct 0-based FOLD_MODELS key
# -----------------------------------------------------------------------------
print("\nSTEP V4.2 — RESOLVING FOLD DATA FROM THE ORIGINAL PIPELINE")

v4_fold_data = {}
for p2_fold in sorted(v4_unique_paths["fold"].unique().tolist()):
    fold_key = int(p2_fold) - 1
    if fold_key not in FOLD_MODELS:
        raise KeyError(
            f"P2 fold {p2_fold} requires FOLD_MODELS[{fold_key}], "
            f"but available keys are {list(FOLD_MODELS.keys())}."
        )
    fold_obj = FOLD_MODELS[fold_key]
    attack_item = fold_obj["attack_test"]
    events = attack_item["events"].copy()
    features = attack_item["features"]
    metadata_raw = attack_item["metadata"]
    metadata = {v4_norm_id(k): v for k, v in metadata_raw.items()}
    gt = {v4_norm_id(x) for x in fold_obj["ground_truth_test"]}
    gt.discard(None)
    bundle = fold_obj["graph"]

    # Use exactly the graph-context model used to produce P2 scores.
    probs = model_scores(bundle["model"], features, bundle["feature_columns"])
    prob_lookup = {v4_norm_id(k): float(v) for k, v in probs.items()}
    feat_lookup = {v4_norm_id(k): k for k in features.index}

    required_event_cols = ["src_node", "dst_node", "operation", "timestamp_rec"]
    absent = [c for c in required_event_cols if c not in events.columns]
    if absent:
        raise RuntimeError(f"Fold {p2_fold} event table missing columns: {absent}")

    print(
        f"P2 Fold {p2_fold} -> FOLD_MODELS[{fold_key}] | "
        f"{fold_obj['training_attack']} -> {fold_obj['testing_attack']} | "
        f"events={len(events):,} | nodes={len(features):,}"
    )

    v4_fold_data[int(p2_fold)] = {
        "fold_obj": fold_obj,
        "events": events,
        "features": features,
        "metadata": metadata,
        "ground_truth": gt,
        "probabilities": prob_lookup,
        "feature_lookup": feat_lookup,
    }


# -----------------------------------------------------------------------------
# V4.3 — benign executable reference from exact existing benign objects
# -----------------------------------------------------------------------------
print("\nSTEP V4.3 — BENIGN EXECUTABLE REFERENCE")

v4_benign_features = benign_train_features.copy()
v4_benign_features.index = [v4_norm_id(x) for x in v4_benign_features.index]
v4_benign_feature_lookup = {v4_norm_id(k): k for k in benign_train_features.index}

v4_metric_cols = ["log_out_degree", "log_total_degree", "log_out_unique_neighbors"]
v4_missing_metrics = [c for c in v4_metric_cols if c not in benign_train_features.columns]
if v4_missing_metrics:
    raise RuntimeError(f"Benign feature columns missing: {v4_missing_metrics}")

v4_benign_family_map = defaultdict(list)
for uid, info in BENIGN_TRAIN_METADATA.items():
    if info.get("type") != "subject":
        continue
    uid_norm = v4_norm_id(uid)
    family = v4_executable_family(info.get("display", ""))
    if uid_norm and family and uid_norm in v4_benign_feature_lookup:
        v4_benign_family_map[family].append(uid_norm)

v4_benign_rows = []
v4_candidate_audit_rows = []

for p2_fold in sorted(v4_fold_data):
    data = v4_fold_data[p2_fold]
    metadata = data["metadata"]
    features = data["features"]
    probs = data["probabilities"]
    gt = data["ground_truth"]
    feature_lookup = data["feature_lookup"]
    fold_paths = v4_unique_paths[v4_unique_paths["fold"] == p2_fold]

    for candidate in sorted(fold_paths["candidate"].dropna().unique().tolist()):
        info = metadata.get(candidate, {})
        display_text = info.get("display", candidate)
        node_type = info.get("type", "unknown")
        family = v4_executable_family(display_text)
        candidate_feature = None
        if candidate in feature_lookup:
            candidate_feature = features.loc[feature_lookup[candidate]]

        if candidate_feature is not None:
            candidate_out = v4_log1p_to_count(candidate_feature["log_out_degree"])
            candidate_total = v4_log1p_to_count(candidate_feature["log_total_degree"])
            candidate_unique = v4_log1p_to_count(candidate_feature["log_out_unique_neighbors"])
        else:
            candidate_out = candidate_total = candidate_unique = np.nan

        benign_ids = v4_benign_family_map.get(family, [])
        out_ref, total_ref, unique_ref = [], [], []
        for benign_id in benign_ids:
            original_index = v4_benign_feature_lookup[benign_id]
            row = benign_train_features.loc[original_index]
            out_ref.append(v4_log1p_to_count(row["log_out_degree"]))
            total_ref.append(v4_log1p_to_count(row["log_total_degree"]))
            unique_ref.append(v4_log1p_to_count(row["log_out_unique_neighbors"]))

        out_ref = np.asarray(out_ref, dtype=float)
        total_ref = np.asarray(total_ref, dtype=float)
        unique_ref = np.asarray(unique_ref, dtype=float)
        out_ref = out_ref[np.isfinite(out_ref)]
        total_ref = total_ref[np.isfinite(total_ref)]
        unique_ref = unique_ref[np.isfinite(unique_ref)]

        cpaths = fold_paths[fold_paths["candidate"] == candidate]
        sources = sorted(cpaths["source"].dropna().unique().tolist())
        targets = sorted(cpaths["target"].dropna().unique().tolist())
        resources = sorted(cpaths["resource"].dropna().unique().tolist())
        terminal_counts = cpaths["terminal_operation"].value_counts().to_dict()
        source_gt = sum(s in gt for s in sources)

        forensic = {
            "fold": p2_fold,
            "candidate": candidate,
            "node_type": node_type,
            "candidate_display": display_text,
            "threat_probability": probs.get(candidate, np.nan),
            "candidate_in_ground_truth": int(candidate in gt),
            "unique_sources": len(sources),
            "sources_in_ground_truth": source_gt,
            "unique_resources": len(resources),
            "unique_targets": len(targets),
            "unique_path_records": len(cpaths),
            "target_operations": str(terminal_counts),
            "source_ids": ";".join(sources),
            "target_ids_sample": ";".join(targets[:50]),
            "benign_reference_same_executable_nodes": len(benign_ids),
        }
        v4_candidate_audit_rows.append(forensic)

        v4_benign_rows.append({
            "fold": p2_fold,
            "candidate": candidate,
            "candidate_display": display_text,
            "executable_family": family,
            "candidate_in_ground_truth": int(candidate in gt),
            "threat_probability": probs.get(candidate, np.nan),
            "benign_matching_process_nodes": len(benign_ids),
            "candidate_outgoing_events": candidate_out,
            "candidate_total_events": candidate_total,
            "candidate_unique_outgoing_neighbors": candidate_unique,
            "benign_outgoing_event_median": float(np.median(out_ref)) if len(out_ref) else np.nan,
            "benign_outgoing_event_p95": float(np.quantile(out_ref, .95)) if len(out_ref) else np.nan,
            "benign_outgoing_event_p99": float(np.quantile(out_ref, .99)) if len(out_ref) else np.nan,
            "out_degree_percentile_vs_same_family": v4_percentile(candidate_out, out_ref),
            "total_degree_percentile_vs_same_family": v4_percentile(candidate_total, total_ref),
            "unique_out_degree_percentile_vs_same_family": v4_percentile(candidate_unique, unique_ref),
        })

v4_benign_reference_df = pd.DataFrame(v4_benign_rows)
v4_candidate_audit_df = pd.DataFrame(v4_candidate_audit_rows)

print("\nCandidate forensic audit — deduplicated path records:")
display(v4_candidate_audit_df)
print("\nSame-executable benign reference comparison:")
display(v4_benign_reference_df)

v4_candidate_audit_df.to_csv(os.path.join(V4_DIR, "candidate_forensic_audit_deduplicated.csv"), index=False)
v4_benign_reference_df.to_csv(os.path.join(V4_DIR, "benign_executable_reference.csv"), index=False)


# -----------------------------------------------------------------------------
# V4.4 — build graph from actual FOLD_MODELS attack_test events
# -----------------------------------------------------------------------------
print("\nSTEP V4.4 — BUILDING THE ATTACK-TEST PROVENANCE GRAPHS")

v4_graphs = {}
v4_graph_summary_rows = []

for p2_fold in sorted(v4_fold_data):
    events = v4_fold_data[p2_fold]["events"]
    src = events["src_node"].apply(v4_norm_id)
    dst = events["dst_node"].apply(v4_norm_id)
    edge_frame = pd.DataFrame({"src": src, "dst": dst}).dropna().drop_duplicates()
    graph = nx.DiGraph()
    graph.add_edges_from(edge_frame.itertuples(index=False, name=None))
    v4_graphs[p2_fold] = graph
    v4_graph_summary_rows.append({
        "fold": p2_fold,
        "graph_nodes": graph.number_of_nodes(),
        "unique_directed_edges": graph.number_of_edges(),
        "source_event_rows": len(events),
    })
    print(
        f"Fold {p2_fold}: nodes={graph.number_of_nodes():,} | "
        f"unique directed edges={graph.number_of_edges():,}"
    )

v4_graph_summary_df = pd.DataFrame(v4_graph_summary_rows)
v4_graph_summary_df.to_csv(os.path.join(V4_DIR, "provenance_graph_summary.csv"), index=False)
display(v4_graph_summary_df)


# -----------------------------------------------------------------------------
# V4.5 — candidate-node removal and static source-target reachability
# -----------------------------------------------------------------------------
print("\nSTEP V4.5 — COUNTERFACTUAL GRAPH REMOVAL")
print("This tests static directed reachability, not time-respecting causal reachability.")

v4_counterfactual_rows = []
v4_pair_audit_rows = []

for p2_fold in sorted(v4_fold_data):
    graph = v4_graphs[p2_fold]
    data = v4_fold_data[p2_fold]
    gt = data["ground_truth"]
    probs = data["probabilities"]
    fold_paths = v4_unique_paths[v4_unique_paths["fold"] == p2_fold].copy()
    candidates = sorted(fold_paths["candidate"].dropna().unique().tolist())

    print("\n" + "-" * 85)
    print("COUNTERFACTUAL ANALYSIS — FOLD", p2_fold)
    print("Graph nodes:", f"{graph.number_of_nodes():,}")
    print("Graph edges:", f"{graph.number_of_edges():,}")

    for candidate_position, candidate in enumerate(candidates):
        candidate_paths = fold_paths[fold_paths["candidate"] == candidate].copy()
        pair_frame = candidate_paths[["source", "target"]].drop_duplicates().reset_index(drop=True)
        total_pairs = len(pair_frame)

        if total_pairs > V4_MAX_PAIRS_PER_CANDIDATE:
            pair_frame = pair_frame.sample(
                n=V4_MAX_PAIRS_PER_CANDIDATE,
                random_state=V4_SEED + p2_fold * 10000 + candidate_position
            ).reset_index(drop=True)

        candidate_present = candidate in graph
        graph_removed = graph.copy()
        if candidate_present:
            graph_removed.remove_node(candidate)

        unique_sources = pair_frame["source"].drop_duplicates().tolist()
        before_cache = {}
        after_cache = {}
        for source in unique_sources:
            before_cache[source] = nx.descendants(graph, source) if source in graph else set()
            after_cache[source] = nx.descendants(graph_removed, source) if source in graph_removed else set()

        before_reachable = 0
        after_reachable = 0
        disconnected = 0
        unexplained_before = 0

        for pair in pair_frame.itertuples(index=False):
            source, target = pair.source, pair.target
            before = target in before_cache.get(source, set())
            after = target in after_cache.get(source, set())
            before_reachable += int(before)
            after_reachable += int(after)
            disconnected += int(before and not after)
            unexplained_before += int(not before)
            v4_pair_audit_rows.append({
                "fold": p2_fold,
                "candidate": candidate,
                "source": source,
                "target": target,
                "reachable_before_removal": bool(before),
                "reachable_after_removal": bool(after),
                "disconnected_after_removal": bool(before and not after),
            })

        if before_reachable:
            survival_rate = after_reachable / before_reachable
            disruption_rate = disconnected / before_reachable
        else:
            survival_rate = np.nan
            disruption_rate = np.nan

        meta = data["metadata"].get(candidate, {})
        display_text = meta.get("display", candidate)
        candidate_paths_count = len(candidate_paths)
        source_ids = candidate_paths["source"].drop_duplicates().tolist()
        source_gt_count = sum(s in gt for s in source_ids)

        v4_counterfactual_rows.append({
            "fold": p2_fold,
            "candidate": candidate,
            "candidate_display": display_text,
            "candidate_in_ground_truth": int(candidate in gt),
            "threat_probability": probs.get(candidate, np.nan),
            "candidate_present_in_graph": bool(candidate_present),
            "graph_nodes_before": graph.number_of_nodes(),
            "graph_edges_before": graph.number_of_edges(),
            "graph_nodes_after": graph_removed.number_of_nodes(),
            "graph_edges_after": graph_removed.number_of_edges(),
            "unique_path_records": candidate_paths_count,
            "unique_sources": candidate_paths["source"].nunique(),
            "sources_in_ground_truth": source_gt_count,
            "source_ground_truth_fraction": source_gt_count / len(source_ids) if source_ids else np.nan,
            "unique_resources": candidate_paths["resource"].nunique(),
            "unique_targets": candidate_paths["target"].nunique(),
            "unique_source_target_pairs": total_pairs,
            "sampled_source_target_pairs": len(pair_frame),
            "sampling_fraction": len(pair_frame) / total_pairs if total_pairs else np.nan,
            "baseline_reachable_pairs": before_reachable,
            "post_removal_reachable_pairs": after_reachable,
            "disconnected_pairs_after_removal": disconnected,
            "unexplained_pairs_before_removal": unexplained_before,
            "alternative_route_survival_rate": survival_rate,
            "structural_disruption_rate": disruption_rate,
        })

        print(
            f"\nCandidate {candidate} | {display_text}"
            f"\n  Threat score: {probs.get(candidate, np.nan):.4f}"
            f"\n  Ground-truth node: {int(candidate in gt)}"
            f"\n  Unique path records: {candidate_paths_count:,}"
            f"\n  Unique source-target pairs: {total_pairs:,}"
            f"\n  Sampled pairs: {len(pair_frame):,}"
            f"\n  Reachable before removal: {before_reachable:,}"
            f"\n  Reachable after removal: {after_reachable:,}"
            f"\n  Disconnected pairs: {disconnected:,}"
            f"\n  Alternative-route survival: {survival_rate}"
            f"\n  Structural disruption: {disruption_rate}"
        )

        del graph_removed

v4_counterfactual_df = pd.DataFrame(v4_counterfactual_rows)
v4_pair_audit_df = pd.DataFrame(v4_pair_audit_rows)

if not v4_counterfactual_df.empty:
    v4_counterfactual_df = v4_counterfactual_df.sort_values(["fold", "candidate"]).reset_index(drop=True)
if not v4_pair_audit_df.empty:
    v4_pair_audit_df = v4_pair_audit_df.sort_values(["fold", "candidate", "source", "target"]).reset_index(drop=True)

print("\nCounterfactual reachability results:")
display(v4_counterfactual_df)
print("\nSampled pair audit (first 50 rows):")
display(v4_pair_audit_df.head(50))

v4_counterfactual_df.to_csv(os.path.join(V4_DIR, "counterfactual_reachability.csv"), index=False)
v4_pair_audit_df.to_csv(os.path.join(V4_DIR, "counterfactual_pair_audit_sample.csv"), index=False)


# -----------------------------------------------------------------------------
# V4.6 — combine candidate, benign-reference and counterfactual measurements
# -----------------------------------------------------------------------------
v4_combined_df = v4_counterfactual_df.merge(
    v4_benign_reference_df,
    on=["fold", "candidate"],
    how="left",
    suffixes=("_counterfactual", "_benign")
)

print("\nCombined candidate assessment:")
display(v4_combined_df)
v4_combined_df.to_csv(os.path.join(V4_DIR, "combined_intervention_assessment.csv"), index=False)


# -----------------------------------------------------------------------------
# V4.7 — apply the same counterfactual measurements to the selected P2 policies
# -----------------------------------------------------------------------------
if "p2_policies_df" in globals() and isinstance(p2_policies_df, pd.DataFrame) and not p2_policies_df.empty:
    policy_cf = p2_policies_df.copy()
    policy_cf["fold"] = pd.to_numeric(policy_cf["fold"], errors="coerce").astype("Int64")
    policy_cf["candidate"] = policy_cf["selected_candidate"].apply(v4_norm_id)
    v4_policy_cf_df = policy_cf.merge(
        v4_counterfactual_df,
        on=["fold", "candidate"],
        how="left",
        suffixes=("_policy", "_counterfactual")
    )
    print("\nProblem 2 policy counterfactual assessment:")
    display(v4_policy_cf_df)
    v4_policy_cf_df.to_csv(os.path.join(V4_DIR, "policy_counterfactual_assessment.csv"), index=False)
else:
    v4_policy_cf_df = pd.DataFrame()
    print("p2_policies_df unavailable or empty; skipped policy-level merge.")


# -----------------------------------------------------------------------------
# V4.8 — plots
# -----------------------------------------------------------------------------
plot_df = v4_counterfactual_df[
    v4_counterfactual_df["structural_disruption_rate"].notna()
].copy()

if not plot_df.empty:
    plot_df["label"] = "F" + plot_df["fold"].astype(str) + " | " + plot_df["candidate"].astype(str)
    ax = plot_df.set_index("label")[[
        "alternative_route_survival_rate", "structural_disruption_rate"
    ]].plot(kind="bar", figsize=(15, 7), ylim=(0, 1), rot=55)
    ax.set_title("MIRAGE V4 — Static Counterfactual Reachability")
    ax.set_ylabel("Fraction of initially reachable sampled pairs")
    ax.set_xlabel("Fold and candidate process")
    ax.legend(["Alternative-route survival", "Structural disconnection"])
    ax.grid(axis="y", alpha=0.25)
    plt.tight_layout()
    v4_plot_path = os.path.join(V4_DIR, "counterfactual_reachability.png")
    plt.savefig(v4_plot_path, dpi=220, bbox_inches="tight")
    plt.show()
    print("Saved:", v4_plot_path)

reference_plot_df = v4_benign_reference_df[
    v4_benign_reference_df["benign_matching_process_nodes"] > 0
].copy()

if not reference_plot_df.empty:
    reference_plot_df["label"] = "F" + reference_plot_df["fold"].astype(str) + " | " + reference_plot_df["candidate"].astype(str)
    ax = reference_plot_df.set_index("label")[[
        "candidate_outgoing_events",
        "benign_outgoing_event_median",
        "benign_outgoing_event_p95",
    ]].plot(kind="bar", figsize=(14, 7), rot=55)
    ax.set_title("Candidate activity vs same-executable benign reference")
    ax.set_ylabel("Approximate outgoing event count")
    ax.set_xlabel("Fold and candidate process")
    ax.legend(["Candidate", "Benign median", "Benign 95th percentile"])
    ax.grid(axis="y", alpha=0.25)
    plt.tight_layout()
    v4_benign_plot_path = os.path.join(V4_DIR, "benign_executable_activity_comparison.png")
    plt.savefig(v4_benign_plot_path, dpi=220, bbox_inches="tight")
    plt.show()
    print("Saved:", v4_benign_plot_path)


# -----------------------------------------------------------------------------
# V4.9 — final output manifest and interpretation
# -----------------------------------------------------------------------------
v4_output_files = [
    "unique_path_records.csv",
    "unique_path_summary.csv",
    "candidate_forensic_audit_deduplicated.csv",
    "benign_executable_reference.csv",
    "provenance_graph_summary.csv",
    "counterfactual_reachability.csv",
    "counterfactual_pair_audit_sample.csv",
    "combined_intervention_assessment.csv",
]
if not v4_policy_cf_df.empty:
    v4_output_files.append("policy_counterfactual_assessment.csv")

print("\n" + "=" * 100)
print("MIRAGE V4 — COUNTERFACTUAL EXPERIMENT FINISHED")
print("=" * 100)
print("Deduplicated path records:", f"{len(v4_unique_paths):,}")
print("Candidates evaluated:", f"{len(v4_counterfactual_df):,}")
print("Sampled pair audit rows:", f"{len(v4_pair_audit_df):,}")
print("Output directory:", V4_DIR)
print("\nFiles:")
for filename in sorted(os.listdir(V4_DIR)):
    path = os.path.join(V4_DIR, filename)
    if os.path.isfile(path):
        print(f"  {filename} ({os.path.getsize(path):,} bytes)")

print("""
SCIENTIFIC LIMITATIONS
1. Graph edges are static and direction-aware, but not timestamp-ordered during reachability.
2. A graph route that survives node deletion may be temporally impossible.
3. A disconnected source-target pair does not prove that a malicious action was prevented.
4. Node-level ground truth does not label every attack intermediary or every benign node.
5. Common executable-family activity is an operational reference, not proof an individual process is benign.
6. This is offline analysis; no Linux process is terminated, blocked or contained.

NEXT: implement time-respecting alternative-path analysis and quantify legitimate
benign dependency impact before making intervention-safety claims.
""")

print("\nMIRAGE COMPLETE PIPELINE INCLUDING RESOURCE-MEDIATED P2 AND V4 FINISHED.")


# =============================================================================
# FINAL — WRITE A COMPLETE RUN MANIFEST AND PACKAGE ALL RESULTS
# =============================================================================
# Packaging is intentionally performed here, after resource-mediated P2 and
# V4 have finished. This avoids the earlier archive-order issue where a ZIP
# was created before those later result directories existed.

from pathlib import Path

final_manifest = {
    "project": "MIRAGE",
    "track": "THEIA_E3 provenance pipeline",
    "dataset_repository": DATASET_REPO,
    "dataset_name": DATABASE,
    "dataset_revision": DATASET_REVISION,
    "random_seed": SEED,
    "timezone": str(TIMEZONE),
    "max_events_per_benign_training_day": MAX_EVENTS_PER_BENIGN_DAY,
    "max_events_per_benign_evaluation_day": MAX_EVENTS_PER_EVALUATION_DAY,
    "missing_event_rates": MISSING_EVENT_RATES,
    "missing_event_repeats_nonzero_rates": MISSING_EVENT_REPEATS,
    "random_forest": {
        "trees": RF_TREES,
        "max_depth": RF_MAX_DEPTH,
        "min_samples_leaf": RF_MIN_SAMPLES_LEAF,
    },
    "validation_quantile": VALIDATION_QUANTILE,
    "research_boundary": (
        "Offline historical-provenance analysis only; no live process termination or containment."
    ),
}

manifest_out = os.path.join(RESULTS_DIR, "final_run_manifest.json")
with open(manifest_out, "w", encoding="utf-8") as f:
    json.dump(final_manifest, f, indent=2)

print("\n" + "=" * 90)
print("FINAL STEP — PACKAGE COMPLETE MIRAGE RESULTS")
print("=" * 90)

zip_path = shutil.make_archive(
    "/content/MIRAGE_COMPLETE_THEIA_E3_RESULTS",
    "zip",
    RESULTS_DIR,
)

print("Complete results archive:", zip_path)
print("Contents include P1-P3, resource-mediated P2, V4, plots, reports and run manifest.")

try:
    from google.colab import files
    files.download(zip_path)
except Exception:
    print("Download from the Colab file browser:", zip_path)

print("\nMIRAGE THEIA_E3 PIPELINE FINISHED.")