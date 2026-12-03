from pathlib import Path
import pandas as pd

AUDIT = Path("data/audit")

new = pd.read_csv(
    AUDIT / "mitre_regex_new_assignments.csv", dtype=str
).fillna("")

catalog = pd.read_csv(
    AUDIT / "official_mitre_technique_catalog.csv", dtype=str
).fillna("")

catalog_ids = set(catalog["Technique_ID"].str.upper())
new["Technique_ID"] = new["Technique_ID"].str.upper()

new["Catalogue_Match"] = new["Technique_ID"].isin(catalog_ids)

status_map = (
    catalog.drop_duplicates("Technique_ID")
    .set_index("Technique_ID")
)

new["Official_Name"] = new["Technique_ID"].map(status_map["Name"])
new["Revoked"] = new["Technique_ID"].map(status_map["Revoked"])
new["Deprecated"] = new["Technique_ID"].map(status_map["Deprecated"])

output = AUDIT / "mitre_new_assignment_catalog_validation.csv"
new.to_csv(output, index=False)

print("=" * 75)
print("NEW MITRE ASSIGNMENT CATALOGUE VALIDATION")
print("=" * 75)

print("New assignments:", len(new))
print("Distinct new technique IDs:", new["Technique_ID"].nunique())
print("Catalogue matches:", int(new["Catalogue_Match"].sum()))
print("Not found:", int((~new["Catalogue_Match"]).sum()))

print("\nCATALOGUE MATCH STATUS:")
print(new["Catalogue_Match"].value_counts().to_string())

print("\nNEW ASSIGNMENTS NOT FOUND IN CATALOGUE:")
print(
    new.loc[
        ~new["Catalogue_Match"],
        ["Record_ID", "Title", "Technique_ID", "Technique_Field"]
    ].to_string(index=False)
)

print("\nSAVED:", output)
print("Source datasets unchanged.")
