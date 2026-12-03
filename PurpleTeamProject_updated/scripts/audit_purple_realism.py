from pathlib import Path
import pandas as pd
import json
import re

DATA = Path("data/processed")
AUDIT = Path("data/audit")

tables = {
    "events": pd.read_csv(DATA / "purple_events.csv", dtype=str),
    "responses": pd.read_csv(DATA / "purple_responses.csv", dtype=str),
    "logs": pd.read_csv(DATA / "purple_logs.csv", dtype=str),
    "network_traffic": pd.read_csv(DATA / "purple_network_traffic.csv", dtype=str),
    "response_metrics": pd.read_csv(DATA / "purple_response_metrics.csv", dtype=str),
}

report = {}

def top_values(df, column, n=15):
    return df[column].value_counts(dropna=False).head(n).to_dict()

# 1. Categorical distributions
for table, columns in {
    "events": [
        "attack_technique", "attack_category",
        "target_system", "success_status"
    ],
    "responses": ["detection_method", "response_action", "effectiveness"],
    "logs": ["log_source", "log_type"],
    "network_traffic": ["protocol", "port"],
}.items():
    report[table] = {
        col: {
            "unique_values": int(tables[table][col].nunique()),
            "top_values": top_values(tables[table], col),
        }
        for col in columns
    }

# 2. Identifier sequence analysis
for table, column in {
    "events": "event_id",
    "responses": "response_id",
    "logs": "log_id",
    "network_traffic": "traffic_id",
    "response_metrics": "metric_id",
}.items():
    values = pd.to_numeric(tables[table][column], errors="coerce")
    report.setdefault("identifier_patterns", {})[table] = {
        "unique_count": int(values.nunique()),
        "minimum": int(values.min()),
        "maximum": int(values.max()),
        "strictly_sequential": bool(
            values.sort_values().reset_index(drop=True).equals(
                pd.Series(range(1, len(values) + 1), dtype="int64")
            )
        ),
    }

# 3. Log-message templates
messages = tables["logs"]["log_message"]

normalized_messages = messages.str.replace(
    r"\bT\d{4}(?:\.\d{3})?\b", "<TECHNIQUE>", regex=True
).str.replace(
    r"\b(?:Database Server|Cloud Infrastructure|Web Server|"
    r"Active Directory|Workstation)\b",
    "<TARGET>",
    regex=True
)

report["log_message_patterns"] = {
    "total_messages": len(messages),
    "unique_original_messages": int(messages.nunique()),
    "unique_normalized_templates": int(normalized_messages.nunique()),
    "most_common_templates": normalized_messages.value_counts().head(10).to_dict(),
}

# 4. Network diversity
traffic = tables["network_traffic"]

report["network_diversity"] = {
    "unique_source_ips": int(traffic["source_ip"].nunique()),
    "unique_destination_ips": int(traffic["destination_ip"].nunique()),
    "unique_source_destination_pairs": int(
        traffic[["source_ip", "destination_ip"]]
        .drop_duplicates().shape[0]
    ),
    "unique_protocols": int(traffic["protocol"].nunique()),
    "unique_ports": int(traffic["port"].nunique()),
}

# 5. Repeated timestamp and metric values
report["repeated_values"] = {
    "event_timestamps": int(tables["events"]["timestamp"].nunique()),
    "response_detection_times": int(
        tables["responses"]["detection_time"].nunique()
    ),
    "response_action_combinations": int(
        tables["responses"][
            ["detection_method", "response_action"]
        ].drop_duplicates().shape[0]
    ),
    "metric_combinations": int(
        tables["response_metrics"][
            [
                "detection_time_seconds",
                "response_time_seconds",
                "false_positive_rate",
                "missed_detection_rate",
            ]
        ].drop_duplicates().shape[0]
    ),
}

output = AUDIT / "purple_dataset_realism_audit.json"
output.write_text(json.dumps(report, indent=4), encoding="utf-8")

print("=" * 85)
print("PURPLE DATASET — REALISM AND PATTERN AUDIT")
print("=" * 85)

for section, result in report.items():
    print(f"\n{section.upper()}")
    print(json.dumps(result, indent=2))

print("\nREPORT:", output)
print("Inspection only — no source data modified.")
