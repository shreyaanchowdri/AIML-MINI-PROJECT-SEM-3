from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/raw/Attack_Dataset.csv"
OUTPUT = ROOT / "data/processed/Attack_Dataset_corrected.csv"
AUDIT = ROOT / "data/audit/scada_correction_log.csv"

df = pd.read_csv(INPUT, low_memory=False)

original = df.copy(deep=True)

mask = df["ID"].between(5056, 5100)

columns = [
    "Target Type",
    "Vulnerability",
    "MITRE Technique",
    "Impact",
    "Detection Method",
    "Solution",
    "Tags",
    "Source"
]

# Preserve original anomalous Target Type values.
df["Original_SCADA_Target_Type"] = pd.NA
df.loc[mask, "Original_SCADA_Target_Type"] = (
    original.loc[mask, "Target Type"]
)

# Preserve original values before applying the mapping.
before = original.loc[mask, columns].copy()

# Candidate corrected mapping.
mapping = {
    "Target Type": "Vulnerability",
    "Vulnerability": "MITRE Technique",
    "MITRE Technique": "Impact",
    "Impact": "Detection Method",
    "Detection Method": "Solution",
    "Solution": "Tags",
    "Tags": "Source",
    "Source": "Unnamed: 15"
}

for destination, source in mapping.items():
    df.loc[mask, destination] = original.loc[mask, source]

# Build correction log.
after = df.loc[mask, columns].copy()

audit = pd.DataFrame({
    "ID": original.loc[mask, "ID"],
    "Title": original.loc[mask, "Title"]
})

for column in columns:
    audit[f"Before_{column}"] = before[column].values
    audit[f"After_{column}"] = after[column].values

audit["Correction_Type"] = "Candidate SCADA field realignment"
audit["Requires_MITRE_Verification"] = True
audit["Requires_Source_Verification"] = True

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
AUDIT.parent.mkdir(parents=True, exist_ok=True)

df.to_csv(OUTPUT, index=False)
audit.to_csv(AUDIT, index=False)

print("=" * 70)
print("SCADA CORRECTION COMPLETE")
print("=" * 70)

print("Original records:", len(original))
print("Corrected records:", int(mask.sum()))
print("Final records:", len(df))

print("\nCorrected files:")
print(OUTPUT)
print(AUDIT)

print("\nOriginal raw dataset remains unchanged.")
