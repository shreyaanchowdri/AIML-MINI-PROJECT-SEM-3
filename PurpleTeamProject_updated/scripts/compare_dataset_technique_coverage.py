from pathlib import Path
import pandas as pd
import json

AUDIT = Path("data/audit")
PROCESSED = Path("data/processed")

primary = pd.read_csv(
    AUDIT / "global_mitre_inventory.csv",
    dtype=str
)

secondary = pd.read_csv(
    PROCESSED / "purple_events_taxonomy_enriched.csv",
    dtype=str
)

catalog = pd.read_csv(
    AUDIT / "official_mitre_technique_catalog.csv",
    dtype=str
)

# Normalize identifiers without changing source files.
primary["Technique_ID"] = primary["Technique_ID"].str.strip()
secondary["attack_technique"] = secondary["attack_technique"].str.strip()
catalog["Technique_ID"] = catalog["Technique_ID"].str.strip()

primary_ids = set(primary["Technique_ID"].dropna())
secondary_ids = set(secondary["attack_technique"].dropna())

common = primary_ids & secondary_ids
primary_only = primary_ids - secondary_ids
secondary_only = secondary_ids - primary_ids

# Count distinct primary records per technique.
primary_counts = (
    primary.dropna(subset=["Technique_ID"])
    .groupby("Technique_ID")["Record_ID"]
    .nunique()
    .rename("Primary_Record_Count")
)

# Count secondary events per technique.
secondary_counts = (
    secondary.groupby("attack_technique")
    .size()
    .rename("Secondary_Event_Count")
)

# Aggregate official catalogue entries by technique ID.
catalog_summary = (
    catalog.groupby("Technique_ID")
    .agg(
        Official_Name=("Name", "first"),
        Official_Domains=("Domains", "first"),
        Revoked=("Revoked", "first"),
        Deprecated=("Deprecated", "first"),
    )
    .reset_index()
)

comparison = pd.DataFrame({
    "Technique_ID": sorted(common)
})

comparison = comparison.merge(
    primary_counts,
    left_on="Technique_ID",
    right_index=True,
    how="left"
)

comparison = comparison.merge(
    secondary_counts,
    left_on="Technique_ID",
    right_index=True,
    how="left"
)

comparison = comparison.merge(
    catalog_summary,
    on="Technique_ID",
    how="left"
)

def classify(row):
    if pd.isna(row["Official_Name"]):
        return "NOT_FOUND_IN_CATALOGUE"
    if str(row["Revoked"]).lower() == "true":
        return "REVOKED"
    if str(row["Deprecated"]).lower() == "true":
        return "DEPRECATED"
    return "ACTIVE"

comparison["Official_Status"] = comparison.apply(classify, axis=1)

comparison = comparison.sort_values(
    "Secondary_Event_Count",
    ascending=False
)

# Save detailed outputs.
comparison_path = AUDIT / "cross_dataset_shared_techniques.csv"
comparison.to_csv(comparison_path, index=False)

primary_only_df = pd.DataFrame({
    "Technique_ID": sorted(primary_only)
})
secondary_only_df = pd.DataFrame({
    "Technique_ID": sorted(secondary_only)
})

primary_only_df.to_csv(
    AUDIT / "primary_only_techniques.csv", index=False
)
secondary_only_df.to_csv(
    AUDIT / "secondary_only_techniques.csv", index=False
)

summary = {
    "primary_unique_techniques": len(primary_ids),
    "secondary_unique_techniques": len(secondary_ids),
    "shared_techniques": len(common),
    "primary_only_techniques": len(primary_only),
    "secondary_only_techniques": len(secondary_only),
    "shared_technique_status": (
        comparison["Official_Status"].value_counts().to_dict()
    ),
    "shared_techniques": comparison.to_dict(orient="records"),
}

summary_path = AUDIT / "cross_dataset_technique_coverage.json"
summary_path.write_text(json.dumps(summary, indent=4), encoding="utf-8")

print("=" * 85)
print("CROSS-DATASET ATT&CK TECHNIQUE COVERAGE")
print("=" * 85)

print("\nUNIQUE TECHNIQUE COUNTS")
print("Primary dataset:", len(primary_ids))
print("Secondary dataset:", len(secondary_ids))
print("Shared:", len(common))
print("Primary only:", len(primary_only))
print("Secondary only:", len(secondary_only))

print("\nSHARED TECHNIQUES")
if comparison.empty:
    print("No shared technique identifiers.")
else:
    print(comparison.to_string(index=False))

print("\nOFFICIAL STATUS OF SHARED TECHNIQUES")
print(comparison["Official_Status"].value_counts().to_string())

print("\nOUTPUT FILES")
print(comparison_path)
print(AUDIT / "primary_only_techniques.csv")
print(AUDIT / "secondary_only_techniques.csv")
print(summary_path)

print("\nComparison only — original datasets unchanged.")
