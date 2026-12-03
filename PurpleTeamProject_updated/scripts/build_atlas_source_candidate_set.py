from pathlib import Path
import pandas as pd

SOURCE = Path("data/processed/Attack_Dataset_normalized.csv")
OUTPUT = Path("data/audit/atlas_source_candidate_records.csv")
EXCLUDED = Path("data/audit/atlas_source_filter_exclusions.csv")

df = pd.read_csv(SOURCE)

source = df["Source"].fillna("").astype(str)

# Match the standalone word ATLAS, not the substring in Atlassian.
mask = source.str.contains(r"\bATLAS\b", case=False, regex=True)

candidates = df.loc[mask].copy()
excluded = df.loc[~mask & source.str.contains(
    "Atlassian", case=False, regex=False
)].copy()

columns = [
    "ID", "Title", "Category", "Attack Type",
    "MITRE Technique", "Source"
]

candidates[columns].to_csv(OUTPUT, index=False)
excluded[columns].to_csv(EXCLUDED, index=False)

print("=" * 85)
print("CORRECTED ATLAS SOURCE FILTER")
print("=" * 85)

print("Total primary dataset records:", len(df))
print("Standalone ATLAS source matches:", len(candidates))
print("Atlassian false positives excluded:", len(excluded))

print("\nCandidate source distribution:")
print(candidates["Source"].value_counts().to_string())

print("\nExcluded records:")
if not excluded.empty:
    print(excluded[columns].to_string(index=False))

print("\nCandidate category distribution:")
print(candidates["Category"].value_counts().to_string())

print("\nCandidate records by original technique identifier:")
print(
    candidates["MITRE Technique"]
    .fillna("<MISSING>")
    .value_counts()
    .to_string()
)

print("\nOutput files:")
print(OUTPUT)
print(EXCLUDED)

print("\nNo source dataset records modified.")
print("=" * 85)
