from pathlib import Path
import pandas as pd

AUDIT = Path("data/audit")

inventory = pd.read_csv(
    AUDIT / "global_mitre_inventory.csv", dtype=str
).fillna("")

catalog = pd.read_csv(
    AUDIT / "official_mitre_technique_catalog.csv"
).fillna("")

catalog["Technique_ID"] = catalog["Technique_ID"].str.upper()
inventory["Technique_ID"] = inventory["Technique_ID"].str.upper()

print("=" * 75)
print("GLOBAL MITRE INVENTORY VALIDATION")
print("=" * 75)

print("Inventory rows:", len(inventory))
print("Unique record IDs:", inventory["Record_ID"].nunique())
print("Unique technique IDs:", inventory["Technique_ID"].nunique())

duplicate_pairs = inventory.duplicated(
    ["Record_ID", "Technique_ID"]
).sum()

print("Duplicate record-technique pairs:", duplicate_pairs)

catalog_lookup = catalog.drop_duplicates(
    "Technique_ID"
).set_index("Technique_ID")

inventory["Catalogue_Match"] = inventory["Technique_ID"].isin(
    catalog_lookup.index
)

inventory["Expected_Status"] = inventory["Technique_ID"].map(
    lambda x: (
        "NOT_FOUND" if x not in catalog_lookup.index
        else "REVOKED" if str(catalog_lookup.loc[x, "Revoked"]).lower() == "true"
        else "DEPRECATED" if str(catalog_lookup.loc[x, "Deprecated"]).lower() == "true"
        else "ACTIVE"
    )
)

inventory["Status_Match"] = (
    inventory["Status"] == inventory["Expected_Status"]
)

print("Catalogue matches:", int(inventory["Catalogue_Match"].sum()))
print("Catalogue misses:", int((~inventory["Catalogue_Match"]).sum()))
print("Status matches:", int(inventory["Status_Match"].sum()))
print("Status mismatches:", int((~inventory["Status_Match"]).sum()))

print("\nSTATUS MISMATCH EXAMPLES:")
print(
    inventory.loc[
        ~inventory["Status_Match"],
        ["Record_ID", "Technique_ID", "Status", "Expected_Status"]
    ].head(20).to_string(index=False)
)

print("\nSTATUS DISTRIBUTION:")
print(inventory["Status"].value_counts().to_string())

print("\nVALIDATION SUMMARY:")
checks = {
    "No duplicate record-technique pairs": duplicate_pairs == 0,
    "All technique IDs found in catalogue": inventory["Catalogue_Match"].all(),
    "All statuses match catalogue": inventory["Status_Match"].all(),
}

for check, passed in checks.items():
    print(("PASS" if passed else "FAIL"), "-", check)

print("\nOverall:", "PASS" if all(checks.values()) else "REVIEW REQUIRED")
print("No source datasets modified.")
