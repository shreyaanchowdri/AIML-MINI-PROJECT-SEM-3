from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/quantum_wireless_review.csv"

df = pd.read_csv(SOURCE, low_memory=False)

mask = (
    df["Category"].astype(str).str.strip()
    == "Quantum Cryptography & Post-Quantum Threats"
) & (
    df["Attack Type"].astype(str).str.strip()
    == "Wireless Attacks (Advanced)"
)

records = df.loc[
    mask,
    [
        "ID",
        "Title",
        "Category",
        "Attack Type",
        "Scenario Description",
        "Target Type",
        "MITRE Technique",
    ]
].copy()

records.to_csv(OUTPUT, index=False)

print("=" * 70)
print("QUANTUM / WIRELESS LABEL REVIEW")
print("=" * 70)

print("Matching records:", len(records))

print("\nFIRST 15 RECORDS")
print(records.head(15).to_string(index=False))

print("\nOUTPUT FILE:", OUTPUT)
