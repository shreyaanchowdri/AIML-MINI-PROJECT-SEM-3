from pathlib import Path
import pandas as pd
import json

DATA = Path("data/processed")
AUDIT = Path("data/audit")

events = pd.read_csv(DATA / "purple_events.csv")
responses = pd.read_csv(DATA / "purple_responses.csv")
logs = pd.read_csv(DATA / "purple_logs.csv")
traffic = pd.read_csv(DATA / "purple_network_traffic.csv")
metrics = pd.read_csv(DATA / "purple_response_metrics.csv")

# Parse timestamps
for df, columns in [
    (events, ["timestamp"]),
    (responses, ["detection_time", "response_time"]),
    (logs, ["timestamp"]),
    (traffic, ["timestamp"]),
]:
    for col in columns:
        df[col] = pd.to_datetime(df[col], errors="coerce")

# Join all tables using event_id
merged = (
    events.merge(responses, on="event_id", suffixes=("_event", "_response"))
    .merge(logs, on="event_id", suffixes=("", "_log"))
    .merge(traffic, on="event_id", suffixes=("", "_traffic"))
    .merge(metrics, on="event_id", suffixes=("", "_metric"))
)

# Calculate independent time intervals
merged["calculated_detection_seconds"] = (
    merged["detection_time"] - merged["timestamp"]
).dt.total_seconds()

merged["calculated_response_seconds"] = (
    merged["response_time"] - merged["detection_time"]
).dt.total_seconds()

merged["calculated_total_response_seconds"] = (
    merged["response_time"] - merged["timestamp"]
).dt.total_seconds()

# Compare against supplied metrics
merged["detection_metric_difference"] = (
    merged["calculated_detection_seconds"]
    - merged["detection_time_seconds"]
)

merged["response_metric_difference"] = (
    merged["calculated_response_seconds"]
    - merged["response_time_seconds"]
)

def count_true(series):
    return int(series.sum())

checks = {
    "event_before_detection": count_true(
        merged["timestamp"] <= merged["detection_time"]
    ),
    "detection_before_response": count_true(
        merged["detection_time"] <= merged["response_time"]
    ),
    "event_log_timestamp_equal": count_true(
        merged["timestamp"] == merged["timestamp_log"]
    ),
    "event_network_timestamp_equal": count_true(
        merged["timestamp"] == merged["timestamp_traffic"]
    ),
    "detection_metric_exact_match": count_true(
        merged["detection_metric_difference"] == 0
    ),
    "response_metric_exact_match": count_true(
        merged["response_metric_difference"] == 0
    ),
    "response_id_equals_event_id": count_true(
        merged["response_id"] == merged["event_id"]
    ),
    "log_id_equals_event_id": count_true(
        merged["log_id"] == merged["event_id"]
    ),
    "traffic_id_equals_event_id": count_true(
        merged["traffic_id"] == merged["event_id"]
    ),
    "metric_id_equals_event_id": count_true(
        merged["metric_id"] == merged["event_id"]
    ),
}

report = {
    "joined_records": len(merged),
    "checks": checks,
    "calculated_detection_seconds": {
        "min": float(merged["calculated_detection_seconds"].min()),
        "max": float(merged["calculated_detection_seconds"].max()),
        "mean": float(merged["calculated_detection_seconds"].mean()),
    },
    "calculated_response_seconds": {
        "min": float(merged["calculated_response_seconds"].min()),
        "max": float(merged["calculated_response_seconds"].max()),
        "mean": float(merged["calculated_response_seconds"].mean()),
    },
    "detection_metric_difference": {
        "min": float(merged["detection_metric_difference"].min()),
        "max": float(merged["detection_metric_difference"].max()),
        "mean_absolute": float(
            merged["detection_metric_difference"].abs().mean()
        ),
    },
    "response_metric_difference": {
        "min": float(merged["response_metric_difference"].min()),
        "max": float(merged["response_metric_difference"].max()),
        "mean_absolute": float(
            merged["response_metric_difference"].abs().mean()
        ),
    },
}

# Save record-level discrepancies for review
discrepancies = merged[
    (merged["timestamp"] > merged["detection_time"])
    | (merged["detection_time"] > merged["response_time"])
    | (merged["timestamp"] != merged["timestamp_log"])
    | (merged["timestamp"] != merged["timestamp_traffic"])
    | (merged["detection_metric_difference"] != 0)
    | (merged["response_metric_difference"] != 0)
]

discrepancies.to_csv(
    AUDIT / "purple_temporal_discrepancies.csv",
    index=False
)

(AUDIT / "purple_temporal_consistency_report.json").write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

print("=" * 80)
print("TEMPORAL AND CROSS-TABLE CONSISTENCY AUDIT")
print("=" * 80)
print("Joined records:", len(merged))

for name, value in checks.items():
    print(f"{name}: {value:,} / {len(merged):,}")

print("\nCALCULATED TIME INTERVALS")
print(json.dumps({
    "detection_seconds": report["calculated_detection_seconds"],
    "response_seconds": report["calculated_response_seconds"],
}, indent=4))

print("\nMETRIC COMPARISON")
print(json.dumps({
    "detection": report["detection_metric_difference"],
    "response": report["response_metric_difference"],
}, indent=4))

print("\nDiscrepant records:", len(discrepancies))
print("Report:", AUDIT / "purple_temporal_consistency_report.json")
print("Discrepancies:", AUDIT / "purple_temporal_discrepancies.csv")
