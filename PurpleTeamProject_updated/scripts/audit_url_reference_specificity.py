from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/url_reference_specificity.csv"

df = pd.read_csv(INPUT, low_memory=False)

records = df[
    df["Source"].astype(str).str.match(
        r"^https?://", case=False
    )
].copy()

def classify_url(value):
    parsed = urlsplit(str(value).strip())
    path = parsed.path.strip("/")

    if not path:
        return "DOMAIN_HOMEPAGE"

    if len(path.split("/")) == 1:
        return "GENERAL_SECTION_OR_LANDING_PAGE"

    return "SPECIFIC_PATH_REFERENCE"

records["URL_Specificity"] = records["Source"].apply(
    classify_url
)

print("=" * 75)
print("URL REFERENCE SPECIFICITY AUDIT")
print("=" * 75)

print("Total URL-backed records:", len(records))
print("Unique URLs:", records["Source"].nunique())

print("\nSPECIFICITY DISTRIBUTION")

counts = records["URL_Specificity"].value_counts()

for label, count in counts.items():
    print(f"{label}: {count} ({count / len(records) * 100:.2f}%)")

print("\nDOMAIN HOMEPAGE REFERENCES")

homepages = records[
    records["URL_Specificity"] == "DOMAIN_HOMEPAGE"
]

print("Records:", len(homepages))
print("Unique homepage URLs:", homepages["Source"].nunique())

print("\nHOMEPAGE URL USAGE")

summary = (
    homepages.groupby("Source")
    .agg(
        Records=("ID", "count"),
        Categories=("Category", "nunique"),
        Attack_Types=("Attack Type", "nunique"),
        Example_ID=("ID", "min"),
    )
    .sort_values("Records", ascending=False)
)

print(summary.head(40).to_string())

print("\nSAVING COMPLETE URL AUDIT")

records.to_csv(OUTPUT, index=False)

print("Saved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
