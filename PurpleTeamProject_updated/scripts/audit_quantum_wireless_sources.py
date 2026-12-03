from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/quantum_wireless_sources.csv"

df = pd.read_csv(SOURCE, low_memory=False)

mask = (
    df["Category"].astype(str).str.strip()
    == "Quantum Cryptography & Post-Quantum Threats"
) & (
    df["Attack Type"].astype(str).str.strip()
    == "Wireless Attacks (Advanced)"
)

records = df.loc[mask].copy()

print("=" * 70)
print("QUANTUM–WIRELESS SOURCE PROVENANCE AUDIT")
print("=" * 70)

print("\nSOURCE VALUE COUNTS")
print(records["Source"].value_counts(dropna=False).to_string())

print("\nSOURCE VALUE DETAILS")
for value in sorted(records["Source"].dropna().astype(str).unique()):
    print(repr(value))

print("\nRECORDS BY SOURCE")
print(
    records.groupby("Source")
    .agg(
        Record_Count=("ID", "count"),
        First_ID=("ID", "min"),
        Last_ID=("ID", "max")
    )
    .sort_values("Record_Count", ascending=False)
    .to_string()
)

records[
    ["ID", "Title", "Source", "MITRE Technique"]
].to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)
print("\nAUDIT COMPLETE")
