from pathlib import Path
import re
import pandas as pd

DATASET = Path("data/processed/Attack_Dataset_normalized.csv")
CATALOG = Path("data/audit/official_atlas_technique_catalog.csv")
OUT_MATCH = Path("data/audit/atlas_cross_reference_candidates.csv")
OUT_UNMATCHED = Path("data/audit/atlas_candidates_without_cross_reference.csv")

df = pd.read_csv(DATASET)
catalog = pd.read_csv(CATALOG)

# Identify records whose source mentions MITRE ATLAS.
mask = df["Source"].fillna("").astype(str).str.contains(
    "ATLAS", case=False, regex=False
)
candidates = df.loc[mask].copy()

# Extract ATT&CK-style IDs from the dataset's original technique text.
pattern = r"\bT\d{4}(?:\.\d{3})?\b"

candidate_rows = []
unmatched_rows = []

for _, record in candidates.iterrows():
    original_text = str(record.get("MITRE Technique", ""))
    extracted_ids = sorted(set(re.findall(pattern, original_text)))

    if not extracted_ids:
        unmatched_rows.append({
            "Record_ID": record["ID"],
            "Title": record["Title"],
            "Category": record["Category"],
            "Attack_Type": record["Attack Type"],
            "Original_MITRE_Text": original_text,
            "Source": record["Source"],
            "Reason": "No ATT&CK-style identifier extracted"
        })
        continue

    found_any = False

    for attack_id in extracted_ids:
        matches = catalog[
            catalog["ATTACK_Cross_Reference_ID"].fillna("").astype(str)
            == attack_id
        ]

        if matches.empty:
            continue

        found_any = True

        for _, atlas in matches.iterrows():
            candidate_rows.append({
                "Record_ID": record["ID"],
                "Title": record["Title"],
                "Category": record["Category"],
                "Attack_Type": record["Attack Type"],
                "Original_MITRE_Text": original_text,
                "Extracted_ATTCK_ID": attack_id,
                "Dataset_Source": record["Source"],
                "Candidate_ATLAS_ID": atlas["ATLAS_ID"],
                "Candidate_ATLAS_Name": atlas["ATLAS_Name"],
                "ATLAS_Level": atlas["Technique_Level"],
                "ATLAS_Maturity": atlas["Maturity"],
                "ATLAS_Description": atlas["Description"],
                "Official_ATTCK_Reference": atlas[
                    "ATTACK_Cross_Reference_ID"
                ]
            })

    if not found_any:
        unmatched_rows.append({
            "Record_ID": record["ID"],
            "Title": record["Title"],
            "Category": record["Category"],
            "Attack_Type": record["Attack Type"],
            "Original_MITRE_Text": original_text,
            "Extracted_ATTCK_IDs": "; ".join(extracted_ids),
            "Source": record["Source"],
            "Reason": "No matching ATLAS ATT&CK cross-reference"
        })

matches_df = pd.DataFrame(candidate_rows)
unmatched_df = pd.DataFrame(unmatched_rows)

OUT_MATCH.parent.mkdir(parents=True, exist_ok=True)
matches_df.to_csv(OUT_MATCH, index=False)
unmatched_df.to_csv(OUT_UNMATCHED, index=False)

print("=" * 85)
print("ATLAS CROSS-REFERENCE CANDIDATE AUDIT")
print("=" * 85)

print("ATLAS-source dataset records:", len(candidates))
print("Records with candidate cross-references:",
      matches_df["Record_ID"].nunique() if not matches_df.empty else 0)
print("Candidate record-to-ATLAS relationships:", len(matches_df))
print("Records without candidate cross-references:", len(unmatched_df))

if not matches_df.empty:
    print("\nCandidate ATLAS techniques:")
    print(
        matches_df.groupby(
            ["Candidate_ATLAS_ID", "Candidate_ATLAS_Name"]
        )["Record_ID"]
        .nunique()
        .sort_values(ascending=False)
        .to_string()
    )

print("\nUnmatched reasons:")
if not unmatched_df.empty:
    print(unmatched_df["Reason"].value_counts().to_string())

print("\nOutputs:")
print(OUT_MATCH)
print(OUT_UNMATCHED)

print("\nIMPORTANT:")
print("These are candidate relationships, NOT verified semantic mappings.")
print("No original dataset records were modified.")

print("=" * 85)
