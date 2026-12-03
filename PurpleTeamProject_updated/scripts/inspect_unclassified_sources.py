from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE_FILE = ROOT / "data/audit/source_provenance_classification.csv"
OUTPUT_FILE = ROOT / "data/audit/unclassified_source_inventory.csv"

df = pd.read_csv(SOURCE_FILE, low_memory=False)

other = df[
    df["Provenance_Class"] == "OTHER_UNVERIFIED_DESCRIPTION"
].copy()

inventory = (
    other.groupby("Source", dropna=False)
    .agg(
        Record_Count=("ID", "count"),
        Example_ID=("ID", "min"),
        Example_Category=("Category", "first"),
        Example_Title=("Title", "first")
    )
    .reset_index()
    .sort_values("Record_Count", ascending=False)
)

inventory.to_csv(OUTPUT_FILE, index=False)

print("=" * 75)
print("UNCLASSIFIED SOURCE INVENTORY")
print("=" * 75)

print("Records:", len(other))
print("Unique source descriptions:", len(inventory))

print("\nTOP 100 SOURCE DESCRIPTIONS")

for _, row in inventory.head(100).iterrows():
    print(
        f'{row["Record_Count"]:4} | '
        f'{row["Source"]} | '
        f'Example ID: {row["Example_ID"]} | '
        f'Category: {row["Example_Category"]}'
    )

print("\nSaved:", OUTPUT_FILE)
print("Original dataset remains unchanged.")
