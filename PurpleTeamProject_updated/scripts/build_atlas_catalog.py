from pathlib import Path
import pandas as pd
import yaml

SOURCE = Path("data/reference/mitre_atlas/ATLAS-2026.09.yaml")
OUTPUT = Path("data/audit/official_atlas_technique_catalog.csv")

with SOURCE.open("r", encoding="utf-8") as f:
    catalogue = yaml.safe_load(f)

techniques = catalogue["techniques"]

rows = []

for identifier, technique in techniques.items():
    identifier = str(identifier)
    is_subtechnique = identifier.count(".") >= 2

    parent_id = (
        identifier.rsplit(".", 1)[0]
        if is_subtechnique
        else ""
    )

    attack_reference = technique.get("attack-reference") or {}

    rows.append({
        "ATLAS_ID": identifier,
        "ATLAS_Name": technique.get("name"),
        "Object_Type": technique.get("object-type"),
        "Technique_Level": (
            "Sub-technique" if is_subtechnique
            else "Parent technique"
        ),
        "Parent_ATLAS_ID": parent_id,
        "Description": technique.get("description"),
        "Platforms": "; ".join(technique.get("platforms", [])),
        "Maturity": technique.get("maturity"),
        "Created_Date": technique.get("created-date"),
        "Modified_Date": technique.get("modified-date"),
        "ATTACK_Cross_Reference_ID": attack_reference.get("id"),
        "ATTACK_Cross_Reference_URL": attack_reference.get("url"),
        "ATLAS_UUID": technique.get("uuid"),
        "Catalogue_Version": catalogue["collection"].get("version"),
    })

df = pd.DataFrame(rows)

assert len(df) == 208, f"Expected 208 techniques, found {len(df)}"
assert df["ATLAS_ID"].notna().all()
assert df["ATLAS_ID"].is_unique
assert df["ATLAS_ID"].str.startswith("AML.T").all()
assert df["ATLAS_Name"].notna().all()

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(OUTPUT, index=False)

print("=" * 80)
print("OFFICIAL MITRE ATLAS INVENTORY BUILD")
print("=" * 80)

print("Catalogue version:", catalogue["collection"]["version"])
print("Total techniques:", len(df))
print("Parent techniques:", (df["Technique_Level"] == "Parent technique").sum())
print("Sub-techniques:", (df["Technique_Level"] == "Sub-technique").sum())
print("Unique identifiers:", df["ATLAS_ID"].nunique())
print("ATT&CK cross-references:", df["ATTACK_Cross_Reference_ID"].notna().sum())
print("Missing descriptions:", df["Description"].isna().sum())
print("Missing maturity:", df["Maturity"].isna().sum())

print("\nMaturity distribution:")
print(df["Maturity"].value_counts(dropna=False).to_string())

print("\nSample inventory:")
print(
    df[["ATLAS_ID", "ATLAS_Name", "Technique_Level",
        "Maturity", "ATTACK_Cross_Reference_ID"]]
    .head(10)
    .to_string(index=False)
)

print("\nOutput:", OUTPUT)
print("=" * 80)
