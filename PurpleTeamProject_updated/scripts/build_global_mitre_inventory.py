from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

DATA = ROOT / "data/processed/Attack_Dataset_normalized.csv"
CATALOG = ROOT / "data/audit/official_mitre_technique_catalog.csv"

OUTPUT = ROOT / "data/audit/global_mitre_inventory.csv"

df = pd.read_csv(DATA, low_memory=False)
catalog = pd.read_csv(CATALOG)

pattern = re.compile(r"(?<![A-Z])T\d{4}(?:\.\d{3})?(?!\d)")

lookup = catalog.set_index("Technique_ID").to_dict("index")

rows = []

for _, record in df.iterrows():

    ids = sorted(set(
        x.upper()
        for x in pattern.findall(str(record["MITRE Technique"]))
    ))

    for technique_id in ids:

        item = lookup.get(technique_id)

        if item is None:
            status = "NOT_FOUND"
            name = ""
            domains = ""
        elif bool(item["Revoked"]):
            status = "REVOKED"
            name = item["Name"]
            domains = item["Domains"]
        elif bool(item["Deprecated"]):
            status = "DEPRECATED"
            name = item["Name"]
            domains = item["Domains"]
        else:
            status = "ACTIVE"
            name = item["Name"]
            domains = item["Domains"]

        rows.append({
            "Record_ID": record["ID"],
            "Title": record["Title"],
            "Category": record["Category"],
            "Technique_ID": technique_id,
            "Official_Name": name,
            "Official_Domains": domains,
            "Status": status,
        })

result = pd.DataFrame(rows)

result.to_csv(OUTPUT, index=False)

print("=" * 75)
print("GLOBAL MITRE INVENTORY")
print("=" * 75)

print("Total dataset records:", len(df))
print("Records with MITRE identifiers:", result["Record_ID"].nunique())
print("Total technique assignments:", len(result))
print("Distinct technique identifiers:", result["Technique_ID"].nunique())

print("\nASSIGNMENT STATUS")
print(result["Status"].value_counts().to_string())

print("\nDISTINCT IDENTIFIER STATUS")
print(
    result.groupby("Status")["Technique_ID"]
    .nunique()
    .to_string()
)

print("\nRECORDS WITHOUT ANY EXTRACTED MITRE IDENTIFIER:",
      len(df) - result["Record_ID"].nunique())

print("\nSAVED:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
