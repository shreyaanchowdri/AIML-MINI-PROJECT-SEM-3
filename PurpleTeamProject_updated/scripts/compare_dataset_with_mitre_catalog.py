from pathlib import Path
import json
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

REFERENCE_DIR = ROOT / "data/reference/mitre_attack_v20.1"
INVENTORY = ROOT / "data/audit/mitre_semantic_review_inventory.csv"

OUTPUT_CATALOG = ROOT / "data/audit/official_mitre_technique_catalog.csv"
OUTPUT_COMPARE = ROOT / "data/audit/mitre_catalog_comparison.csv"

FILES = {
    "enterprise-attack.json": "Enterprise",
    "mobile-attack.json": "Mobile",
    "ics-attack.json": "ICS",
}

catalog = {}

for filename, domain_name in FILES.items():

    filepath = REFERENCE_DIR / filename

    print(f"Reading {filename}...")

    with open(filepath, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    objects = bundle.get("objects", [])

    for obj in objects:

        if obj.get("type") != "attack-pattern":
            continue

        external_ids = [
            ref.get("external_id")
            for ref in obj.get("external_references", [])
            if ref.get("source_name") in (
                "mitre-attack",
                "mitre-mobile-attack",
                "mitre-ics-attack",
            )
            and ref.get("external_id", "").startswith("T")
        ]

        for technique_id in external_ids:

            technique_id = technique_id.upper()

            if technique_id not in catalog:
                catalog[technique_id] = {
                    "Technique_ID": technique_id,
                    "Name": obj.get("name", ""),
                    "Description": obj.get("description", ""),
                    "Domains": set(),
                    "Is_Subtechnique": obj.get(
                        "x_mitre_is_subtechnique", False
                    ),
                    "Revoked": obj.get("revoked", False),
                    "Deprecated": obj.get("x_mitre_deprecated", False),
                    "STIX_ID": obj.get("id", ""),
                }

            catalog[technique_id]["Domains"].add(domain_name)

catalog_rows = []

for item in catalog.values():

    row = item.copy()
    row["Domains"] = "; ".join(sorted(row["Domains"]))
    catalog_rows.append(row)

catalog_df = pd.DataFrame(catalog_rows)

catalog_df = catalog_df.sort_values("Technique_ID")

catalog_df.to_csv(OUTPUT_CATALOG, index=False)

# Compare the existing dataset inventory with the official catalogue.
inventory = pd.read_csv(INVENTORY)

comparison = inventory.merge(
    catalog_df,
    left_on="MITRE_Technique_ID",
    right_on="Technique_ID",
    how="left",
    indicator=True
)

comparison["Catalog_Status"] = comparison["_merge"].map({
    "both": "FOUND_IN_OFFICIAL_CATALOG",
    "left_only": "NOT_FOUND_IN_OFFICIAL_CATALOG",
})

comparison = comparison.drop(columns=["_merge", "Technique_ID"])

comparison.to_csv(OUTPUT_COMPARE, index=False)

print("\n" + "=" * 75)
print("OFFICIAL MITRE CATALOG COMPARISON")
print("=" * 75)

print("Official unique technique IDs:", len(catalog_df))
print("Dataset unique technique IDs:", len(inventory))

print("\nDOMAIN DISTRIBUTION")

print(
    catalog_df["Domains"]
    .value_counts()
    .to_string()
)

print("\nDATASET ID VALIDATION")

print(
    comparison["Catalog_Status"]
    .value_counts()
    .to_string()
)

print("\nTECHNIQUES NOT FOUND")

missing = comparison[
    comparison["Catalog_Status"] == "NOT_FOUND_IN_OFFICIAL_CATALOG"
]

if missing.empty:
    print("None")
else:
    print(
        missing[
            ["MITRE_Technique_ID", "Record_Count"]
        ].to_string(index=False)
    )

print("\nDEPRECATED OR REVOKED DATASET TECHNIQUES")

inactive = comparison[
    (comparison["Revoked"] == True) |
    (comparison["Deprecated"] == True)
]

if inactive.empty:
    print("None")
else:
    print(
        inactive[
            [
                "MITRE_Technique_ID",
                "Name",
                "Revoked",
                "Deprecated",
            ]
        ].to_string(index=False)
    )

print("\nSAVED FILES")
print(OUTPUT_CATALOG)
print(OUTPUT_COMPARE)

print("\nOriginal datasets unchanged.")
print("AUDIT COMPLETE")

