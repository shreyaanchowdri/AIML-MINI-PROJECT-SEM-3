
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DATA_FILE = PROJECT_ROOT / "data/raw/Attack_Dataset.csv"
AUDIT_DIR = PROJECT_ROOT / "data/audit"

AUDIT_DIR.mkdir(parents=True, exist_ok=True)

# Load original dataset without modifying it
df = pd.read_csv(DATA_FILE, low_memory=False)

unnamed_column = "Unnamed: 15"

# Identify records containing values in the unnamed column
anomalies = df[df[unnamed_column].notna()].copy()

print("=" * 70)
print("STRUCTURAL ANOMALY INVESTIGATION")
print("=" * 70)

print("\nTotal records:", len(df))
print("Records with extra-column values:", len(anomalies))

print("\n[1] EXTRA COLUMN VALUE DISTRIBUTION")
print(anomalies[unnamed_column].value_counts(dropna=False).to_string())

print("\n[2] ANOMALOUS RECORD SUMMARY")

columns_to_inspect = [
    "ID",
    "Title",
    "Category",
    "Attack Type",
    "Scenario Description",
    "Tags",
    "Source",
    unnamed_column
]

print(
    anomalies[columns_to_inspect]
    .to_string(index=False, max_colwidth=100)
)

print("\n[3] FIRST THREE ANOMALOUS RECORDS")

for _, row in anomalies.head(3).iterrows():
    print("\n" + "-" * 70)

    for column in df.columns:
        print(f"{column}: {row[column]}")

# Save every anomalous record separately for investigation
output_file = AUDIT_DIR / "structural_anomalies.csv"

anomalies.to_csv(output_file, index=False)

print("\n[4] INVESTIGATION FILE SAVED")
print(output_file)

print("\n" + "=" * 70)
print("INVESTIGATION COMPLETED")
print("=" * 70)
