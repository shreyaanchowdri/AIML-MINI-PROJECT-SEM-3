from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/quantum_wireless_batch_audit.csv"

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
print("QUANTUM–WIRELESS BATCH STRUCTURE AUDIT")
print("=" * 70)

print("Total records:", len(records))
print("Minimum ID:", records["ID"].min())
print("Maximum ID:", records["ID"].max())
print("Unique titles:", records["Title"].nunique())
print("Unique descriptions:", records["Scenario Description"].nunique())
print("Unique target types:", records["Target Type"].nunique())
print("Unique MITRE Technique values:", records["MITRE Technique"].nunique())

print("\nID SEQUENCE")
ids = sorted(records["ID"].dropna().astype(int).tolist())
if ids:
    print("Consecutive IDs:", all(
        ids[i] + 1 == ids[i + 1]
        for i in range(len(ids) - 1)
    ))

print("\nMISSING VALUES")
for column in [
    "Title",
    "Scenario Description",
    "Target Type",
    "MITRE Technique",
    "Source",
]:
    print(f"{column}: {records[column].isna().sum()}")

print("\nMOST COMMON TARGET TYPES")
print(records["Target Type"].value_counts().head(15).to_string())

print("\nMOST COMMON MITRE TECHNIQUE VALUES")
print(records["MITRE Technique"].value_counts().head(15).to_string())

print("\nALL TITLES")
for _, row in records.sort_values("ID").iterrows():
    print(f'{int(row["ID"])}: {row["Title"]}')

records.to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)
print("\nAUDIT COMPLETE")
