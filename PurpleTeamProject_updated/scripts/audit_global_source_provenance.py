from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_normalized.csv"

df = pd.read_csv(SOURCE, low_memory=False)

source = df["Source"].fillna("[MISSING]").astype(str).str.strip()

print("=" * 75)
print("GLOBAL SOURCE PROVENANCE AUDIT")
print("=" * 75)

print("Total records:", len(df))
print("Missing source values:", (source == "[MISSING]").sum())
print("Unique source labels:", source.nunique())

print("\nTOP 40 SOURCE LABELS")
print(source.value_counts().head(40).to_string())

print("\nSOURCE LABELS CONTAINING SIMULATION / LAB")
mask = source.str.contains(
    r"simulat|synthetic|educational|controlled lab|field lab|lab setup",
    case=False,
    regex=True
)

print("Matching records:", int(mask.sum()))
print("Percentage:", round(mask.mean() * 100, 2), "%")

print("\nCATEGORY DISTRIBUTION OF THESE RECORDS")
print(
    df.loc[mask, "Category"]
    .value_counts()
    .head(25)
    .to_string()
)

print("\nTOP SOURCE LABELS BY CATEGORY")
summary = (
    df.assign(Source_Audit=source)
    .groupby(["Category", "Source_Audit"])
    .size()
    .reset_index(name="Records")
    .sort_values("Records", ascending=False)
)

print(summary.head(40).to_string(index=False))

print("\nAUDIT COMPLETE")
