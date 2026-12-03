from pathlib import Path
import pandas as pd

root = Path.cwd()
audit = root / "data/audit"

batch_files = {
    1: audit / "atlas_batch1_review_decisions.csv",
    2: audit / "atlas_batch2_review_decisions.csv",
    3: audit / "atlas_batch3_review_decisions.csv",
    4: audit / "atlas_batch4_review_decisions.csv",
}

frames = []

for batch, path in batch_files.items():
    if not path.exists():
        raise FileNotFoundError(f"Missing batch file: {path}")

    df = pd.read_csv(path)
    df["Review_Batch"] = batch
    frames.append(df)

master = pd.concat(frames, ignore_index=True, sort=False)

candidate_path = audit / "atlas_source_candidate_records.csv"
candidates = pd.read_csv(candidate_path)

if "ID" in candidates.columns:
    expected_ids = set(candidates["ID"].dropna().astype(int))
elif "Record_ID" in candidates.columns:
    expected_ids = set(candidates["Record_ID"].dropna().astype(int))
else:
    raise ValueError("Candidate inventory has no recognized record ID column.")

master["Record_ID"] = pd.to_numeric(
    master["Record_ID"], errors="raise"
).astype(int)

actual_ids = set(master["Record_ID"])

duplicate_ids = master.loc[
    master["Record_ID"].duplicated(keep=False), "Record_ID"
].tolist()

missing_ids = sorted(expected_ids - actual_ids)
unexpected_ids = sorted(actual_ids - expected_ids)

valid_statuses = {
    "VERIFIED",
    "PLAUSIBLE_NEEDS_REVIEW",
    "MISMATCH",
    "NO_MAPPING",
}

mapped = master["Human_Review_Status"] != "NO_MAPPING"

checks = {
    "Exactly 42 consolidated decisions": len(master) == 42,
    "No duplicate record IDs": master["Record_ID"].is_unique,
    "All 42 candidate records accounted for": actual_ids == expected_ids,
    "No unexpected records": len(unexpected_ids) == 0,
    "All review statuses valid": master["Human_Review_Status"].isin(valid_statuses).all(),
    "All mapped ATLAS IDs are present": (
        master.loc[mapped, "Selected_ATLAS_ID"].fillna("").str.strip().ne("").all()
    ),
    "All review rationales present": (
        master["Review_Rationale"].fillna("").str.strip().ne("").all()
    ),
}

print("CONSOLIDATED ATLAS REVIEW — VALIDATION")
print("=" * 70)

for name, passed in checks.items():
    print(f"{'PASS' if passed else 'FAIL'}: {name}")

print(f"\nTotal decisions: {len(master)}")
print(f"Expected candidate records: {len(expected_ids)}")
print(f"Duplicate IDs: {duplicate_ids}")
print(f"Missing IDs: {missing_ids}")
print(f"Unexpected IDs: {unexpected_ids}")

print("\nConsolidated status distribution:")
print(master["Human_Review_Status"].value_counts().to_string())

if not all(checks.values()):
    raise SystemExit("\nCONSOLIDATION VALIDATION FAILED — MASTER FILE NOT APPROVED")

output = audit / "atlas_master_review_decisions.csv"
master = master.sort_values("Record_ID").reset_index(drop=True)
master.to_csv(output, index=False)

print("\n" + "=" * 70)
print("CONSOLIDATION VALIDATION PASSED")
print(f"Master file: {output}")
print("All 42 candidate records reconciled.")
