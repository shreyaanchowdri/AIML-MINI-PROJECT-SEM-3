from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/audit/refined_source_provenance.csv"
OUTPUT = ROOT / "data/audit/source_review_inventory.csv"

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

inventory = (
    review.groupby(
        ["Source", "Refined_Provenance_Class"],
        dropna=False
    )
    .agg(
        Record_Count=("ID", "count"),
        Example_ID=("ID", "min"),
        Example_Title=("Title", "first"),
        Example_Category=("Category", "first"),
    )
    .reset_index()
    .sort_values(
        ["Record_Count", "Source"],
        ascending=[False, True]
    )
)

inventory["Source_Review_Status"] = "NOT_REVIEWED"
inventory["Source_Identity_Confirmed"] = ""
inventory["Official_URL"] = ""
inventory["Review_Notes"] = ""

inventory.to_csv(OUTPUT, index=False)

print("=" * 75)
print("SOURCE-LEVEL REVIEW INVENTORY")
print("=" * 75)

print("Queued records:", len(review))
print("Distinct source/class combinations:", len(inventory))
print("Distinct source strings:", review["Source"].nunique())

print("\nRECORDS BY PROVENANCE CLASS")
print(
    review["Refined_Provenance_Class"]
    .value_counts()
    .to_string()
)

print("\nTOP 50 SOURCE DESCRIPTIONS")

for _, row in inventory.head(50).iterrows():
    print(
        f'{row["Record_Count"]:5} | '
        f'{row["Refined_Provenance_Class"]} | '
        f'{row["Source"]}'
    )

print("\nSaved:", OUTPUT)
print("Original datasets unchanged.")
print("AUDIT COMPLETE")
