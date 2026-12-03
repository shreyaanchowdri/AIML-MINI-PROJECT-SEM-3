from pathlib import Path
import pandas as pd
import json

DATA = Path("data/processed")
AUDIT = Path("data/audit")
AUDIT.mkdir(parents=True, exist_ok=True)

FILES = {
    "events": "purple_events.csv",
    "responses": "purple_responses.csv",
    "logs": "purple_logs.csv",
    "network_traffic": "purple_network_traffic.csv",
    "response_metrics": "purple_response_metrics.csv",
}

PRIMARY_KEYS = {
    "events": "event_id",
    "responses": "response_id",
    "logs": "log_id",
    "network_traffic": "traffic_id",
    "response_metrics": "metric_id",
}

TIMESTAMP_COLUMNS = {
    "events": ["timestamp"],
    "responses": ["detection_time", "response_time"],
    "logs": ["timestamp"],
    "network_traffic": ["timestamp"],
    "response_metrics": [],
}

NUMERIC_COLUMNS = {
    "responses": ["effectiveness"],
    "network_traffic": ["port", "payload_size"],
    "response_metrics": [
        "detection_time_seconds",
        "response_time_seconds",
        "false_positive_rate",
        "missed_detection_rate",
    ],
}

tables = {
    name: pd.read_csv(DATA / filename, dtype=str)
    for name, filename in FILES.items()
}

report = {
    "tables": {},
    "relationships": {},
    "overall": {},
}

print("=" * 85)
print("PURPLE DATASET — DATA QUALITY AUDIT")
print("=" * 85)

# 1. Table-level checks
for name, df in tables.items():
    pk = PRIMARY_KEYS[name]

    missing = df.isna().sum().to_dict()
    blank = {
        col: int((df[col].fillna("").str.strip() == "").sum())
        for col in df.columns
        if col != "_source_line"
    }

    duplicate_pk = int(df[pk].duplicated().sum())

    timestamp_results = {}
    for col in TIMESTAMP_COLUMNS[name]:
        parsed = pd.to_datetime(df[col], errors="coerce")
        timestamp_results[col] = {
            "invalid_count": int(parsed.isna().sum()),
            "min": str(parsed.min()),
            "max": str(parsed.max()),
        }

    numeric_results = {}
    for col in NUMERIC_COLUMNS.get(name, []):
        numeric = pd.to_numeric(df[col], errors="coerce")
        numeric_results[col] = {
            "invalid_count": int(numeric.isna().sum()),
            "min": float(numeric.min()) if numeric.notna().any() else None,
            "max": float(numeric.max()) if numeric.notna().any() else None,
        }

    report["tables"][name] = {
        "rows": len(df),
        "columns": len(df.columns) - 1,
        "primary_key": pk,
        "duplicate_primary_keys": duplicate_pk,
        "missing_values": missing,
        "blank_values": blank,
        "timestamps": timestamp_results,
        "numeric_columns": numeric_results,
    }

    print(f"\n{name.upper()}")
    print("  Rows:", len(df))
    print("  Duplicate primary keys:", duplicate_pk)
    print("  Missing values:", sum(missing.values()))
    print("  Blank values:", sum(blank.values()))

    for col, result in timestamp_results.items():
        print(f"  {col}: invalid={result['invalid_count']}")

    for col, result in numeric_results.items():
        print(
            f"  {col}: invalid={result['invalid_count']}, "
            f"min={result['min']}, max={result['max']}"
        )

# 2. Foreign-key relationships
event_ids = set(tables["events"]["event_id"].dropna())

for name in ["responses", "logs", "network_traffic", "response_metrics"]:
    df = tables[name]
    foreign_ids = set(df["event_id"].dropna())

    orphan_ids = foreign_ids - event_ids
    missing_event_ids = int(df["event_id"].isna().sum())

    relationship = {
        "records": len(df),
        "unique_event_ids": len(foreign_ids),
        "orphan_event_ids": len(orphan_ids),
        "missing_event_ids": missing_event_ids,
        "orphan_examples": sorted(orphan_ids)[:10],
    }

    report["relationships"][f"{name}_to_events"] = relationship

    print(f"\n{name.upper()} → EVENTS")
    print("  Unique event IDs:", len(foreign_ids))
    print("  Orphan event IDs:", len(orphan_ids))
    print("  Missing event IDs:", missing_event_ids)

# 3. Event-level identifier coverage
event_pk = tables["events"]["event_id"]

for name, df in tables.items():
    pk = PRIMARY_KEYS[name]
    values = set(df[pk].dropna())
    report["tables"][name]["unique_identifier_count"] = len(values)

# 4. Save audit report
report["overall"] = {
    "total_records": sum(len(df) for df in tables.values()),
    "table_count": len(tables),
    "event_records": len(tables["events"]),
}

output = AUDIT / "purple_dataset_quality_report.json"
output.write_text(json.dumps(report, indent=4), encoding="utf-8")

print("\n" + "=" * 85)
print("TOTAL RECORDS:", report["overall"]["total_records"])
print("QUALITY REPORT:", output)
print("AUDIT COMPLETED — RESULTS REQUIRE INTERPRETATION")
print("=" * 85)
