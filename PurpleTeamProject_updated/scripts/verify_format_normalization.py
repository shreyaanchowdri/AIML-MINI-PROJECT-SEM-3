from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_corrected.csv"
OUTPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
LOG = ROOT / "data/audit/format_normalization_log.csv"

original = pd.read_csv(SOURCE, low_memory=False)
normalized = pd.read_csv(OUTPUT, low_memory=False)
log = pd.read_csv(LOG)

print("=" * 65)
print("NORMALIZATION VERIFICATION")
print("=" * 65)

checks = {}

checks["Same record count"] = len(original) == len(normalized)
checks["Same column names"] = list(original.columns) == list(normalized.columns)
checks["Same ID sequence"] = original["ID"].equals(normalized["ID"])
checks["Unique IDs preserved"] = normalized["ID"].is_unique
checks["Exactly 9 logged corrections"] = len(log) == 9

# Verify that only the two intended columns changed.
unchanged_columns = [
    col for col in original.columns
    if col not in ["Category", "Attack Type"]
]

checks["All other columns unchanged"] = original[
    unchanged_columns
].equals(normalized[unchanged_columns])

# Verify exact changed cells against the log.
actual_changes = []

for column in ["Category", "Attack Type"]:
    mask = original[column] != normalized[column]

    for idx in original.index[mask]:
        actual_changes.append({
            "ID": original.loc[idx, "ID"],
            "Column": column,
            "Original_Value": original.loc[idx, column],
            "Normalized_Value": normalized.loc[idx, column],
        })

actual = pd.DataFrame(actual_changes)
expected = log[
    ["ID", "Column", "Original_Value", "Normalized_Value"]
]

checks["Actual changes match correction log"] = (
    actual.sort_values(["ID", "Column"]).reset_index(drop=True)
    .equals(
        expected.sort_values(["ID", "Column"]).reset_index(drop=True)
    )
)

# Check that the known variants no longer exist.
remaining_variants = {
    "Category": ["Network security", " Mobile Security"],
    "Attack Type": [
        "SQL Injection ",
        "Argument-based fuzzing",
        "Living Off the Land",
        "Malicious package injection",
        "Network fuzzing",
    ],
}

for column, values in remaining_variants.items():
    checks[f"No remaining variants in {column}"] = not normalized[
        column
    ].isin(values).any()

for name, passed in checks.items():
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

print("\nOverall:", "PASS" if all(checks.values()) else "FAIL")
