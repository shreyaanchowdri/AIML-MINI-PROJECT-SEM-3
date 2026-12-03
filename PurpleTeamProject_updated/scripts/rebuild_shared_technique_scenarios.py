from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/processed"
AUDIT = ROOT / "data/audit"

primary = pd.read_csv(
    DATA / "Attack_Dataset_normalized.csv",
    dtype=str
).fillna("")

secondary = pd.read_csv(
    DATA / "purple_events_taxonomy_enriched.csv",
    dtype=str
).fillna("")

pattern = re.compile(r"(?<![A-Z])T\d{4}(?:\.\d{3})?(?!\d)")

shared_ids = sorted(
    set(secondary["attack_technique"].str.strip())
)

scenario_rows = []

for _, record in primary.iterrows():
    extracted_ids = set(
        x.upper() for x in pattern.findall(record["MITRE Technique"])
    )

    for technique in shared_ids:
        if technique in extracted_ids:
            scenario_rows.append({
                "Record_ID": record["ID"],
                "Title": record["Title"],
                "Category": record["Category"],
                "Attack_Type": record["Attack Type"],
                "Technique_ID": technique,
                "MITRE_Technique_Field": record["MITRE Technique"],
                "Scenario_Description": record["Scenario Description"],
            })

inventory = pd.DataFrame(scenario_rows)

secondary_counts = (
    secondary["attack_technique"]
    .str.strip()
    .value_counts()
    .to_dict()
)

summary_rows = []

for technique in shared_ids:
    subset = inventory[
        inventory["Technique_ID"] == technique
    ]

    summary_rows.append({
        "Technique_ID": technique,
        "Primary_Record_Count": len(subset),
        "Secondary_Event_Count": secondary_counts.get(technique, 0),
        "Primary_Category_Count": subset["Category"].nunique(),
        "Primary_Attack_Type_Count": subset["Attack_Type"].nunique(),
        "Primary_Scenario_Count": subset["Title"].nunique(),
    })

summary = pd.DataFrame(summary_rows)

inventory_path = AUDIT / "shared_technique_primary_scenario_inventory.csv"
summary_path = AUDIT / "shared_technique_scenario_summary.csv"

inventory.to_csv(inventory_path, index=False)
summary.to_csv(summary_path, index=False)

print("=" * 85)
print("CORRECTED SHARED TECHNIQUE SCENARIO AUDIT")
print("=" * 85)

print("\nTECHNIQUE SUMMARY:")
print(summary.to_string(index=False))

print("\nPRIMARY SCENARIO INVENTORY")
print("Total primary scenario-technique assignments:", len(inventory))
print("Unique primary records:", inventory["Record_ID"].nunique())

print("\nSAMPLE PRIMARY SCENARIOS:")
for technique in shared_ids:
    subset = inventory[inventory["Technique_ID"] == technique]
    print(f"\n{technique} — {len(subset)} primary records")
    for title in subset["Title"].head(5):
        print(" -", title)

print("\nOUTPUTS:")
print(inventory_path)
print(summary_path)

print("\nSource datasets unchanged.")
