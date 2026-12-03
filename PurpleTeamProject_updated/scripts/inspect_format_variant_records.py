from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/processed/Attack_Dataset_corrected.csv"
OUTPUT = ROOT / "data/audit/format_variant_records.csv"

df = pd.read_csv(FILE, low_memory=False)

category_variants = {
    "Network Security",
    "Network security",
    " Mobile Security",
    "Mobile Security"
}

attack_variants = {
    "SQL Injection ",
    "SQL Injection",
    "Argument-Based Fuzzing",
    "Argument-based fuzzing",
    "Living Off The Land",
    "Living Off the Land",
    "Malicious Package Injection",
    "Malicious package injection",
    "Network Fuzzing",
    "Network fuzzing"
}

category_mask = df["Category"].isin(category_variants)
attack_mask = df["Attack Type"].isin(attack_variants)

selected = df.loc[
    category_mask | attack_mask,
    ["ID", "Title", "Category", "Attack Type"]
].copy()

print("=" * 75)
print("FORMATTING VARIANT RECORD INSPECTION")
print("=" * 75)

print("Affected records:", len(selected))

print("\nCATEGORY VARIANTS")
print(
    selected[
        selected["Category"].isin(category_variants)
    ].to_string(index=False)
)

print("\nATTACK TYPE VARIANTS")
print(
    selected[
        selected["Attack Type"].isin(attack_variants)
    ].to_string(index=False)
)

selected.to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)
