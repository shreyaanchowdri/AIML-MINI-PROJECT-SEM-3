from pathlib import Path
import pandas as pd
import json

DATA = Path("data/processed")
AUDIT = Path("data/audit")

source = DATA / "purple_events.csv"
output = DATA / "purple_events_taxonomy_enriched.csv"

df = pd.read_csv(source, dtype=str)

# Preserve the original category without modification.
df["attack_category_original"] = df["attack_category"]

# Explicitly validated mapping for this dataset's seven techniques.
tactic_mapping = {
    "T1021": "Lateral Movement",
    "T1059": "Execution",
    "T1071": "Command and Control",
    "T1133": "Persistence",
    "T1190": "Initial Access",
    "T1486": "Impact",
    "T1566": "Initial Access",
}

df["validated_attack_tactic"] = df["attack_technique"].map(tactic_mapping)

df["taxonomy_validation"] = df.apply(
    lambda row: (
        "ORIGINAL_CATEGORY_MATCH"
        if row["attack_category"] == row["validated_attack_tactic"]
        else "NORMALIZED_TACTIC_ADDED"
    ),
    axis=1,
)

if df["validated_attack_tactic"].isna().any():
    raise ValueError("Unmapped technique found. Output not approved.")

if len(df) != 10_000:
    raise ValueError("Unexpected record count.")

if df["event_id"].duplicated().any():
    raise ValueError("Duplicate event IDs found.")

df.to_csv(output, index=False)

report = {
    "source": str(source),
    "output": str(output),
    "records": len(df),
    "original_category_preserved": True,
    "new_field": "validated_attack_tactic",
    "mapping": tactic_mapping,
    "validation_distribution": df["taxonomy_validation"].value_counts().to_dict(),
    "unmapped_techniques": int(df["validated_attack_tactic"].isna().sum()),
    "source_data_modified": False,
}

report_path = AUDIT / "purple_taxonomy_enrichment_report.json"
report_path.write_text(json.dumps(report, indent=4), encoding="utf-8")

print("=" * 75)
print("TAXONOMY ENRICHMENT REPORT")
print("=" * 75)
print("Records:", len(df))
print("Original category preserved:", report["original_category_preserved"])
print("Validation distribution:")
print(df["taxonomy_validation"].value_counts().to_string())
print("Unmapped techniques:", report["unmapped_techniques"])
print("Enriched file:", output)
print("Audit report:", report_path)
print("Original dataset unchanged.")
