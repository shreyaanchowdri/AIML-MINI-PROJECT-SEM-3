from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/mitre_homepage_reference_review.csv"

df = pd.read_csv(INPUT, low_memory=False)

mask = df["Source"].astype(str).str.contains(
    r"attack\.mitre\.org",
    case=False,
    regex=True
)

records = df.loc[mask].copy()

print("=" * 75)
print("MITRE HOMEPAGE REFERENCE AUDIT")
print("=" * 75)

print("Matching records:", len(records))
print("Unique categories:", records["Category"].nunique())
print("Unique attack types:", records["Attack Type"].nunique())
print("Unique MITRE values:", records["MITRE Technique"].nunique())

print("\nCATEGORY DISTRIBUTION")
print(records["Category"].value_counts().to_string())

print("\nMOST COMMON MITRE TECHNIQUE VALUES")
print(records["MITRE Technique"].value_counts().head(30).to_string())

print("\nFIRST 30 RECORDS")

columns = [
    "ID",
    "Title",
    "Category",
    "Attack Type",
    "MITRE Technique",
    "Source",
]

print(
    records[columns]
    .head(30)
    .to_string(index=False)
)

records[columns + ["Scenario Description"]].to_csv(
    OUTPUT,
    index=False
)

print("\nSaved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
