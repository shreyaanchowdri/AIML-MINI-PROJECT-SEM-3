from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_corrected.csv"
OUTPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
LOG = ROOT / "data/audit/format_normalization_log.csv"

category_mapping = {
    "Network security": "Network Security",
    " Mobile Security": "Mobile Security",
}

attack_mapping = {
    "SQL Injection ": "SQL Injection",
    "Argument-based fuzzing": "Argument-Based Fuzzing",
    "Living Off the Land": "Living Off The Land",
    "Malicious package injection": "Malicious Package Injection",
    "Network fuzzing": "Network Fuzzing",
}

df = pd.read_csv(SOURCE, low_memory=False)
original = df.copy(deep=True)

changes = []

for column, mapping in [
    ("Category", category_mapping),
    ("Attack Type", attack_mapping),
]:
    for old_value, new_value in mapping.items():
        mask = df[column] == old_value

        for _, row in df.loc[mask].iterrows():
            changes.append({
                "ID": row["ID"],
                "Column": column,
                "Original_Value": old_value,
                "Normalized_Value": new_value,
            })

        df.loc[mask, column] = new_value

log = pd.DataFrame(
    changes,
    columns=[
        "ID",
        "Column",
        "Original_Value",
        "Normalized_Value",
    ],
)

df.to_csv(OUTPUT, index=False)
log.to_csv(LOG, index=False)

print("=" * 65)
print("FORMAT NORMALIZATION REPORT")
print("=" * 65)

print("Original records:", len(original))
print("Normalized records:", len(df))
print("Total corrections:", len(log))

print("\nCorrections by column:")
print(log["Column"].value_counts().to_string())

print("\nOutput:", OUTPUT)
print("Correction log:", LOG)
