from pathlib import Path
import pandas as pd
import re

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/audit/refined_source_provenance.csv"
VARIANTS_OUTPUT = ROOT / "data/audit/source_name_variant_groups.csv"
MAPPING_OUTPUT = ROOT / "data/audit/source_name_normalization_candidates.csv"

df = pd.read_csv(INPUT, low_memory=False)

review_classes = [
    "NAMED_SOURCE_CANDIDATE_REQUIRES_VERIFICATION",
    "URL_REFERENCE_REQUIRES_VERIFICATION",
    "UNRESOLVED_SOURCE_DESCRIPTION",
    "GENERIC_PUBLICATION_DESCRIPTION",
]

review = df[
    df["Refined_Provenance_Class"].isin(review_classes)
].copy()

def normalize_candidate(value):
    if pd.isna(value):
        return ""

    value = re.sub(r"\s+", " ", str(value).strip())

    # Preserve URLs as separate values.
    if value.lower().startswith(("http://", "https://")):
        return value.rstrip("/").lower()

    # Normalize comma-separated source ordering and capitalization.
    parts = [part.strip().casefold() for part in value.split(",")]
    parts = sorted(part for part in parts if part)

    return " | ".join(parts)

review["Normalization_Candidate"] = review["Source"].apply(
    normalize_candidate
)

mapping = (
    review.groupby(
        ["Normalization_Candidate", "Source"],
        dropna=False
    )
    .size()
    .reset_index(name="Record_Count")
)

group_summary = (
    mapping.groupby("Normalization_Candidate")
    .agg(
        Variant_Count=("Source", "nunique"),
        Total_Records=("Record_Count", "sum"),
        Original_Labels=("Source", lambda x: " || ".join(sorted(x)))
    )
    .reset_index()
)

variants = group_summary[
    group_summary["Variant_Count"] > 1
].sort_values(
    ["Variant_Count", "Total_Records"],
    ascending=False
)

mapping.to_csv(MAPPING_OUTPUT, index=False)
variants.to_csv(VARIANTS_OUTPUT, index=False)

print("=" * 75)
print("SOURCE NAME VARIANT AUDIT")
print("=" * 75)

print("Original distinct source descriptions:", review["Source"].nunique())
print("Candidate normalized groups:", group_summary.shape[0])
print("Groups with multiple original variants:", len(variants))

print("\nTOP 40 VARIANT GROUPS")

for _, row in variants.head(40).iterrows():
    print(
        f'\nRecords: {row["Total_Records"]} | '
        f'Variants: {row["Variant_Count"]}'
    )
    print("Candidate key:", row["Normalization_Candidate"])
    print("Original labels:", row["Original_Labels"])

print("\nFILES SAVED")
print(VARIANTS_OUTPUT)
print(MAPPING_OUTPUT)

print("\nOriginal dataset unchanged.")
print("No source labels were automatically merged.")
print("AUDIT COMPLETE")
