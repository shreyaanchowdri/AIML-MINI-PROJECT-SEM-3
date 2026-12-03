from pathlib import Path
import pandas as pd
import re

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/audit/refined_source_provenance.csv"
OUTPUT = ROOT / "data/audit/source_variant_type_analysis.csv"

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

def parse_source(value):
    value = re.sub(r"\s+", " ", str(value).strip())
    return tuple(part.strip() for part in value.split(","))

def classify_group(group):
    labels = group["Source"].dropna().unique().tolist()

    parsed = [parse_source(label) for label in labels]

    normalized_order = {
        tuple(part.casefold() for part in parts)
        for parts in parsed
    }

    if len(normalized_order) == 1:
        return "CAPITALIZATION_OR_WHITESPACE_ONLY"

    return "SOURCE_ORDER_VARIATION"

review["Variant_Key"] = review["Source"].apply(
    lambda value: tuple(sorted(
        part.strip().casefold()
        for part in str(value).split(",")
    ))
)

rows = []

for key, group in review.groupby("Variant_Key"):
    labels = group["Source"].dropna().unique().tolist()

    if len(labels) <= 1:
        continue

    rows.append({
        "Variant_Key": " | ".join(key),
        "Variant_Count": len(labels),
        "Record_Count": len(group),
        "Variant_Type": classify_group(group),
        "Original_Labels": " || ".join(sorted(labels)),
    })

result = pd.DataFrame(rows)

result.to_csv(OUTPUT, index=False)

print("=" * 75)
print("SOURCE VARIANT TYPE ANALYSIS")
print("=" * 75)

print("Variant groups:", len(result))

print("\nGROUP COUNTS")
print(result["Variant_Type"].value_counts().to_string())

print("\nAFFECTED RECORD COUNTS")
print(
    result.groupby("Variant_Type")["Record_Count"]
    .sum()
    .to_string()
)

print("\nEXAMPLES")
for _, row in result.head(30).iterrows():
    print(
        f'\n{row["Variant_Type"]} | '
        f'{row["Record_Count"]} records'
    )
    print(row["Original_Labels"])

print("\nSaved:", OUTPUT)
print("No source values modified.")
print("AUDIT COMPLETE")
