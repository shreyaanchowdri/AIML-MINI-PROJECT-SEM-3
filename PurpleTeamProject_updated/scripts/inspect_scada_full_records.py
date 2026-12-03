from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/raw/Attack_Dataset.csv"
OUTPUT = ROOT / "data/audit/scada_full_records.csv"

df = pd.read_csv(FILE, low_memory=False)

scada = df[
    (df["ID"] >= 5056) &
    (df["ID"] <= 5100)
].copy()

columns = [
    "ID",
    "Title",
    "Tools Used",
    "Attack Steps ",
    "Target Type",
    "Vulnerability",
    "MITRE Technique",
    "Impact",
    "Detection Method",
    "Solution",
    "Tags",
    "Source",
    "Unnamed: 15"
]

scada[columns].to_csv(OUTPUT, index=False)

print("SCADA FULL RECORD INSPECTION")
print("=" * 80)

for _, row in scada[columns].iterrows():
    print(f"\nID: {row['ID']}")
    for col in columns[1:]:
        print(f"{col}: {row[col]}")

print("\n" + "=" * 80)
print(f"Total records: {len(scada)}")
print(f"Saved to: {OUTPUT}")