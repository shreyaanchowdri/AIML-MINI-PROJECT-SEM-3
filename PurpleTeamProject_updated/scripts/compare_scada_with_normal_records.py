from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/raw/Attack_Dataset.csv"
OUTPUT = ROOT / "data/audit/scada_normal_comparison.csv"

df = pd.read_csv(FILE, low_memory=False)

scada_ids = list(range(5056, 5101))

scada = df[df["ID"].isin(scada_ids)]

normal = df[
    (~df["ID"].isin(scada_ids)) &
    (df["Unnamed: 15"].isna())
]

columns = [
    "ID",
    "Title",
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

print("=" * 80)
print("SCADA VS NORMAL RECORD COMPARISON")
print("=" * 80)

print("\nNORMAL RECORD EXAMPLES")

for _, row in normal.sample(
    n=min(10, len(normal)),
    random_state=42
)[columns].iterrows():

    print("\n" + "-" * 60)

    for col in columns:
        print(f"{col}: {row[col]}")

print("\nSCADA RECORD EXAMPLES")

for _, row in scada.head(5)[columns].iterrows():

    print("\n" + "-" * 60)

    for col in columns:
        print(f"{col}: {row[col]}")

comparison = pd.concat(
    [
        normal.sample(n=min(10, len(normal)), random_state=42),
        scada.head(5)
    ]
)

comparison[columns].to_csv(OUTPUT, index=False)

print("\nComparison saved to:")
print(OUTPUT)