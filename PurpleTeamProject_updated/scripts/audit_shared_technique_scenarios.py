from pathlib import Path
import pandas as pd

DATA = Path("data/processed")
AUDIT = Path("data/audit")

primary = pd.read_csv(
    DATA / "Attack_Dataset_normalized.csv",
    dtype=str
)

secondary = pd.read_csv(
    DATA / "purple_events_taxonomy_enriched.csv",
    dtype=str
)

required = [
    "ID", "Title", "Category", "Attack Type",
    "Scenario Description", "MITRE Technique"
]

missing = [c for c in required if c not in primary.columns]
if missing:
    raise ValueError(f"Primary dataset missing columns: {missing}")

primary["MITRE Technique"] = (
    primary["MITRE Technique"].fillna("").str.strip()
)

secondary["attack_technique"] = (
    secondary["attack_technique"].fillna("").str.strip()
)

shared = sorted(
    set(primary["MITRE Technique"])
    & set(secondary["attack_technique"])
)

review_rows = []
summary_rows = []

for technique in shared:
    p = primary[
        primary["MITRE Technique"].str.contains(
            rf"(?<![A-Z0-9]){technique}(?![A-Z0-9])",
            regex=True
        )
    ].copy()

    s = secondary[
        secondary["attack_technique"] == technique
    ].copy()

    summary_rows.append({
        "Technique_ID": technique,
        "Primary_Records": len(p),
        "Secondary_Events": len(s),
        "Primary_Categories": p["Category"].nunique(),
        "Primary_Attack_Types": p["Attack Type"].nunique(),
        "Secondary_Categories": s["validated_attack_tactic"].nunique(),
        "Secondary_Target_Systems": s["target_system"].nunique(),
    })

    p["Shared_Technique"] = technique
    p["Secondary_Event_Count"] = len(s)

    review_rows.append(p[required + [
        "Shared_Technique", "Secondary_Event_Count"
    ]])

summary = pd.DataFrame(summary_rows)

review = pd.concat(review_rows, ignore_index=True)
review = review.drop_duplicates(subset=["ID", "Shared_Technique"])

summary_path = AUDIT / "shared_technique_scenario_summary.csv"
review_path = AUDIT / "shared_technique_primary_scenario_inventory.csv"

summary.to_csv(summary_path, index=False)
review.to_csv(review_path, index=False)

print("=" * 85)
print("SHARED TECHNIQUE — SCENARIO COMPATIBILITY INVENTORY")
print("=" * 85)

print("\nTECHNIQUE-LEVEL SUMMARY")
print(summary.to_string(index=False))

print("\nTHREE PRIMARY SCENARIO EXAMPLES PER TECHNIQUE")

for technique in shared:
    subset = review[review["Shared_Technique"] == technique].head(3)

    print(f"\n--- {technique} ---")

    for _, row in subset.iterrows():
        print(f"Record ID: {row['ID']}")
        print(f"Title: {row['Title']}")
        print(f"Category: {row['Category']}")
        print(f"Attack Type: {row['Attack Type']}")
        print(f"Scenario: {str(row['Scenario Description'])[:350]}")
        print("-" * 50)

print("\nTOTAL PRIMARY SCENARIOS FOR REVIEW:", len(review))
print("SUMMARY:", summary_path)
print("REVIEW INVENTORY:", review_path)
print("\nInspection only — original datasets unchanged.")
