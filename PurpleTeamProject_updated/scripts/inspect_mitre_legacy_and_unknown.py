from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

DATA = ROOT / "data/processed/Attack_Dataset_normalized.csv"
CATALOG = ROOT / "data/audit/official_mitre_technique_catalog.csv"
INVENTORY = ROOT / "data/audit/mitre_semantic_review_inventory.csv"

OUTPUT = ROOT / "data/audit/mitre_legacy_unknown_record_review.csv"

df = pd.read_csv(DATA, low_memory=False)
catalog = pd.read_csv(CATALOG)
inventory = pd.read_csv(INVENTORY)

pattern = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

# Identify missing, revoked and deprecated identifiers.
missing_ids = set(
    inventory.loc[
        inventory["MITRE_Technique_ID"].isin(
            ["T1094.002", "T1391", "T1591.005"]
        ),
        "MITRE_Technique_ID"
    ]
)

inactive = catalog[
    catalog["Revoked"].fillna(False).astype(bool) |
    catalog["Deprecated"].fillna(False).astype(bool)
]

inactive_ids = set(inactive["Technique_ID"])

review_ids = missing_ids | inactive_ids

rows = []

for _, record in df.iterrows():

    record_ids = set(
        x.upper()
        for x in pattern.findall(str(record["MITRE Technique"]))
    )

    matched = record_ids.intersection(review_ids)

    for technique_id in matched:

        official = catalog[
            catalog["Technique_ID"] == technique_id
        ]

        if official.empty:
            official_name = ""
            domains = ""
            revoked = ""
            deprecated = ""
            status = "NOT_FOUND_IN_CURRENT_CATALOG"
        else:
            item = official.iloc[0]

            official_name = item["Name"]
            domains = item["Domains"]
            revoked = item["Revoked"]
            deprecated = item["Deprecated"]

            if bool(revoked):
                status = "REVOKED"
            elif bool(deprecated):
                status = "DEPRECATED"
            else:
                status = "ACTIVE"

        rows.append({
            "Record_ID": record["ID"],
            "Title": record["Title"],
            "Category": record["Category"],
            "Attack_Type": record["Attack Type"],
            "Scenario_Description": record["Scenario Description"],
            "Technique_ID": technique_id,
            "Official_Technique_Name": official_name,
            "Official_Domains": domains,
            "Revoked": revoked,
            "Deprecated": deprecated,
            "Review_Status": status,
            "Source": record["Source"],
        })

result = pd.DataFrame(rows)

result = result.sort_values(
    ["Review_Status", "Technique_ID", "Record_ID"]
)

result.to_csv(OUTPUT, index=False)

print("=" * 75)
print("MITRE LEGACY AND UNKNOWN RECORD INVESTIGATION")
print("=" * 75)

print("Distinct identifiers under review:", len(review_ids))
print("Affected dataset records:", result["Record_ID"].nunique())
print("Technique-record assignments:", len(result))

print("\nREVIEW STATUS")
print(result["Review_Status"].value_counts().to_string())

print("\nRECORDS WITH UNKNOWN IDENTIFIERS")
print(
    result[result["Review_Status"] == "NOT_FOUND_IN_CURRENT_CATALOG"][
        ["Record_ID", "Title", "Technique_ID", "Scenario_Description"]
    ].to_string(index=False)
)

print("\nREVOKED AND DEPRECATED TECHNIQUES")
print(
    result[result["Review_Status"].isin(["REVOKED", "DEPRECATED"])][
        [
            "Record_ID",
            "Title",
            "Technique_ID",
            "Official_Technique_Name",
            "Review_Status",
        ]
    ].to_string(index=False)
)

print("\nSaved:", OUTPUT)
print("Original datasets unchanged.")
print("AUDIT COMPLETE")
