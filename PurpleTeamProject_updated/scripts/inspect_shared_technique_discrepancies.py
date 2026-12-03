from pathlib import Path
import pandas as pd
import re

DATA = Path("data/processed")
AUDIT = Path("data/audit")

primary = pd.read_csv(
    DATA / "Attack_Dataset_normalized.csv", dtype=str
).fillna("")

inventory = pd.read_csv(
    AUDIT / "global_mitre_inventory.csv", dtype=str
).fillna("")

pattern = re.compile(r"(?<![A-Z0-9])T\d{4}(?:\.\d{3})?(?![A-Z0-9])")

for technique in ["T1133", "T1190"]:
    regex_ids = set()

    for _, row in primary[["ID", "MITRE Technique"]].iterrows():
        if technique in set(pattern.findall(row["MITRE Technique"])):
            regex_ids.add(row["ID"])

    inventory_ids = set(
        inventory.loc[
            inventory["Technique_ID"].eq(technique), "Record_ID"
        ]
    )

    regex_only = sorted(regex_ids - inventory_ids)
    inventory_only = sorted(inventory_ids - regex_ids)

    print("\n" + "=" * 75)
    print(f"TECHNIQUE: {technique}")
    print("=" * 75)
    print("Regex records:", len(regex_ids))
    print("Inventory records:", len(inventory_ids))
    print("Regex-only IDs:", regex_only)
    print("Inventory-only IDs:", inventory_only)

    if regex_only:
        print("\nRECORDS PRESENT IN REGEX BUT MISSING FROM INVENTORY:")
        print(
            primary.loc[
                primary["ID"].isin(regex_only),
                ["ID", "Title", "MITRE Technique"]
            ].to_string(index=False)
        )

    if inventory_only:
        print("\nRECORDS PRESENT IN INVENTORY BUT MISSING FROM REGEX:")
        print(
            inventory.loc[
                (inventory["Technique_ID"] == technique)
                & inventory["Record_ID"].isin(inventory_only),
                ["Record_ID", "Title", "Technique_ID"]
            ].to_string(index=False)
        )

print("\nDiagnostic complete. No source files modified.")
