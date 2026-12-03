from pathlib import Path
import pandas as pd
import re

AUDIT = Path("data/audit")
DATA = Path("data/processed")

primary = pd.read_csv(
    DATA / "Attack_Dataset_normalized.csv", dtype=str
)

inventory = pd.read_csv(
    AUDIT / "global_mitre_inventory.csv", dtype=str
)

secondary = pd.read_csv(
    DATA / "purple_events_taxonomy_enriched.csv", dtype=str
)

pattern = re.compile(r"(?<![A-Z0-9])T\d{4}(?:\.\d{3})?(?![A-Z0-9])")

shared_ids = sorted(
    set(secondary["attack_technique"].dropna().str.strip())
)

results = []

for technique in shared_ids:
    exact_count = int(
        primary["MITRE Technique"].fillna("").str.strip().eq(technique).sum()
    )

    extracted_record_ids = set()

    for _, row in primary[["ID", "MITRE Technique"]].iterrows():
        identifiers = set(pattern.findall(str(row["MITRE Technique"])))
        if technique in identifiers:
            extracted_record_ids.add(row["ID"])

    inventory_count = inventory.loc[
        inventory["Technique_ID"].eq(technique),
        "Record_ID"
    ].nunique()

    results.append({
        "Technique_ID": technique,
        "Exact_Field_Matches": exact_count,
        "Regex_Extracted_Primary_Records": len(extracted_record_ids),
        "Global_Inventory_Primary_Records": inventory_count,
        "Regex_vs_Inventory_Match": (
            len(extracted_record_ids) == inventory_count
        ),
    })

result = pd.DataFrame(results)

output = AUDIT / "shared_technique_count_reconciliation.csv"
result.to_csv(output, index=False)

print("=" * 85)
print("SHARED TECHNIQUE COUNT RECONCILIATION")
print("=" * 85)
print(result.to_string(index=False))

print("\nAll regex counts match inventory:",
      result["Regex_vs_Inventory_Match"].all())

print("\nOutput:", output)
print("Original datasets unchanged.")
