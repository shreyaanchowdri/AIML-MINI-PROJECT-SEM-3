from pathlib import Path
import pandas as pd
import hashlib

ROOT = Path(__file__).resolve().parents[1]

RAW = ROOT / "data/raw/Attack_Dataset.csv"
CORRECTED = ROOT / "data/processed/Attack_Dataset_corrected.csv"
AUDIT = ROOT / "data/audit/scada_correction_log.csv"

EXPECTED_SHA256 = (
    "130e90c57e33d1791a3f2aad07855dcc80e7d6b0727ecd421376abc2550283d4"
)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

raw = pd.read_csv(RAW, low_memory=False)
fixed = pd.read_csv(CORRECTED, low_memory=False)
audit = pd.read_csv(AUDIT, low_memory=False)

print("=" * 70)
print("INDEPENDENT SCADA CORRECTION VERIFICATION")
print("=" * 70)

print("\n1. DATASET SIZE")
print("Original:", raw.shape)
print("Corrected:", fixed.shape)

print("\n2. ORIGINAL FILE INTEGRITY")
actual_hash = sha256(RAW)
print("Expected SHA256:", EXPECTED_SHA256)
print("Actual SHA256:  ", actual_hash)
print("Original unchanged:", actual_hash == EXPECTED_SHA256)

print("\n3. RECORD AND ID INTEGRITY")
print("Same number of records:", len(raw) == len(fixed))
print("Same ID sequence:", raw["ID"].equals(fixed["ID"]))
print("Unique corrected IDs:", fixed["ID"].is_unique)
print("Audit records:", len(audit))

mask = raw["ID"].between(5056, 5100)

print("\n4. CORRECTION SCOPE")
print("Target records in original:", int(mask.sum()))
print("Target records in corrected:", int(
    fixed["ID"].between(5056, 5100).sum()
))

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

print("\n5. FIELD MAPPING VERIFICATION")

for destination, source in mapping.items():
    expected = raw.loc[mask, source].reset_index(drop=True)
    actual = fixed.loc[mask, destination].reset_index(drop=True)

    print(
        f"{destination}:",
        "PASS" if expected.equals(actual) else "FAIL"
    )

print("\n6. NON-SCADA RECORD VERIFICATION")

outside = ~mask
common_columns = list(raw.columns)

unchanged = True

for column in common_columns:
    if not raw.loc[outside, column].reset_index(drop=True).equals(
        fixed.loc[outside, column].reset_index(drop=True)
    ):
        print("Changed outside SCADA range:", column)
        unchanged = False

print("All non-SCADA records unchanged:", unchanged)

print("\n7. AUDIT LOG")
print("Audit contains 45 records:", len(audit) == 45)
print("Audit IDs match SCADA range:",
      set(audit["ID"]) == set(range(5056, 5101)))

print("\n" + "=" * 70)
print("VERIFICATION FINISHED")
print("=" * 70)
