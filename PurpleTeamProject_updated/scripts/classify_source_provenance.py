from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE_FILE = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT_FILE = ROOT / "data/audit/source_provenance_classification.csv"

df = pd.read_csv(SOURCE_FILE, low_memory=False)

def classify_source(value):
    if pd.isna(value) or not str(value).strip():
        return "MISSING"

    value = str(value).strip()
    lower = value.lower()

    if re.search(r"https?://|www\.", lower):
        return "URL_REFERENCE_REQUIRES_VERIFICATION"

    if re.search(
        r"simulat|synthetic|fictional|educational scenario|"
        r"controlled lab|lab setup|field lab",
        lower
    ):
        return "SIMULATION_OR_SYNTHETIC"

    if lower in {
        "real-world",
        "real world",
        "internal",
        "custom",
        "research",
        "educational"
    }:
        return "GENERIC_UNVERIFIED_DESCRIPTION"

    if re.search(
        r"mitre|owasp|sans|hackerone|portswigger|"
        r"microsoft|aws|github|kubernetes|red canary",
        lower
    ):
        return "NAMED_REFERENCE_REQUIRES_VERIFICATION"

    return "OTHER_UNVERIFIED_DESCRIPTION"


df["Provenance_Class"] = df["Source"].apply(classify_source)

print("=" * 75)
print("SOURCE PROVENANCE CLASSIFICATION")
print("=" * 75)

print("\nRECORD COUNTS")
counts = df["Provenance_Class"].value_counts()

for category, count in counts.items():
    print(
        f"{category}: {count} "
        f"({count / len(df) * 100:.2f}%)"
    )

print("\nUNIQUE SOURCE STRINGS PER CLASS")

for category, group in df.groupby("Provenance_Class"):
    print(f"\n{category}: {group['Source'].nunique()} unique values")

    examples = group["Source"].dropna().value_counts().head(10)

    for source, count in examples.items():
        print(f"  {source} ({count})")

df.to_csv(OUTPUT_FILE, index=False)

print("\nSaved:", OUTPUT_FILE)
print("\nOriginal dataset was not modified.")
print("AUDIT COMPLETE")
