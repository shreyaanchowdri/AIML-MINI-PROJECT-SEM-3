from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/mitre_semantic_review_inventory.csv"

df = pd.read_csv(INPUT, low_memory=False)

# Select records containing a MITRE ATT&CK source reference
records = df[
    df["Source"].astype(str).str.contains(
        "attack.mitre.org",
        case=False,
        na=False
    )
].copy()

pattern = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

inventory = {}

for _, row in records.iterrows():

    techniques = set(
        item.upper()
        for item in pattern.findall(str(row["MITRE Technique"]))
    )

    for technique in techniques:

        if technique not in inventory:
            inventory[technique] = []

        inventory[technique].append({
            "ID": row["ID"],
            "Title": row["Title"],
            "Category": row["Category"],
            "Attack_Type": row["Attack Type"],
            "Scenario": row["Scenario Description"],
        })

output_rows = []

for technique, examples in inventory.items():

    output_rows.append({
        "MITRE_Technique_ID": technique,
        "Record_Count": len(examples),
        "Record_IDs": "; ".join(
            str(x["ID"]) for x in examples
        ),
        "Example_Titles": " || ".join(
            x["Title"] for x in examples[:5]
        ),
        "Example_Categories": "; ".join(
            sorted(set(x["Category"] for x in examples))
        ),
        "Validation_Status": "NOT_VALIDATED",
    })

result = pd.DataFrame(output_rows)

result = result.sort_values(
    by=["Record_Count", "MITRE_Technique_ID"],
    ascending=[False, True]
)

result.to_csv(OUTPUT, index=False)

print("=" * 75)
print("MITRE SEMANTIC REVIEW INVENTORY")
print("=" * 75)

print("MITRE-referenced records:", len(records))
print("Unique technique IDs:", len(result))
print("Total technique assignments:", len(result) and sum(result["Record_Count"]))

print("\nTOP 25 TECHNIQUES BY RECORD COUNT")

print(
    result[
        ["MITRE_Technique_ID", "Record_Count"]
    ].head(25).to_string(index=False)
)

print("\nREVIEW STATUS")
print(result["Validation_Status"].value_counts().to_string())

print("\nSaved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
