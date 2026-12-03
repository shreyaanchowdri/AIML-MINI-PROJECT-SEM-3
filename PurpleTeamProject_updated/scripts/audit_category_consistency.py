from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

SOURCE = ROOT / "data/processed/Attack_Dataset_normalized.csv"
AUDIT_DIR = ROOT / "data/audit"

AUDIT_DIR.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(SOURCE, low_memory=False)

# Remove surrounding whitespace for analysis only.
# Do not modify the source dataset.
df["Category_Audit"] = df["Category"].astype(str).str.strip()
df["Attack_Type_Audit"] = df["Attack Type"].astype(str).str.strip()

print("=" * 75)
print("CATEGORY–ATTACK TYPE CONSISTENCY AUDIT")
print("=" * 75)

print("Total records:", len(df))
print("Unique categories:", df["Category_Audit"].nunique())
print("Unique attack types:", df["Attack_Type_Audit"].nunique())

# 1. Count every Category–Attack Type combination.
combinations = (
    df.groupby(
        ["Category_Audit", "Attack_Type_Audit"],
        dropna=False
    )
    .size()
    .reset_index(name="Record_Count")
    .sort_values("Record_Count", ascending=False)
)

combinations.to_csv(
    AUDIT_DIR / "category_attack_type_counts.csv",
    index=False
)

# 2. Find Attack Types assigned to multiple Categories.
cross_category = (
    df.groupby("Attack_Type_Audit")
    .agg(
        Record_Count=("ID", "count"),
        Category_Count=("Category_Audit", "nunique"),
        Categories=(
            "Category_Audit",
            lambda x: " | ".join(sorted(x.unique()))
        )
    )
    .reset_index()
)

cross_category = cross_category[
    (cross_category["Record_Count"] >= 2)
    & (cross_category["Category_Count"] > 1)
].sort_values(
    ["Category_Count", "Record_Count"],
    ascending=False
)

cross_category.to_csv(
    AUDIT_DIR / "attack_types_across_categories.csv",
    index=False
)

# 3. Identify category–attack-type combinations with multiple records.
# These are useful for manual semantic review.
repeated_combinations = combinations[
    combinations["Record_Count"] >= 5
].copy()

repeated_combinations.to_csv(
    AUDIT_DIR / "repeated_category_attack_type_pairs.csv",
    index=False
)

# 4. Export representative records for cross-category Attack Types.
review_types = set(cross_category["Attack_Type_Audit"])

review_records = df[
    df["Attack_Type_Audit"].isin(review_types)
][
    [
        "ID",
        "Title",
        "Category",
        "Attack Type",
        "Scenario Description"
    ]
].copy()

review_records.to_csv(
    AUDIT_DIR / "cross_category_attack_type_records.csv",
    index=False
)

# 5. Print audit summary.
print("\nATTACK TYPES ASSIGNED TO MULTIPLE CATEGORIES")
print("Count:", len(cross_category))

print("\nTOP 20 CROSS-CATEGORY ATTACK TYPES")
if not cross_category.empty:
    print(
        cross_category.head(20).to_string(index=False)
    )
else:
    print("No cross-category Attack Types found.")

print("\nTOP 25 CATEGORY–ATTACK TYPE COMBINATIONS")
print(
    combinations.head(25).to_string(index=False)
)

print("\nREPEATED COMBINATIONS (5 OR MORE RECORDS)")
print("Count:", len(repeated_combinations))

print("\nFILES GENERATED:")
print("- category_attack_type_counts.csv")
print("- attack_types_across_categories.csv")
print("- repeated_category_attack_type_pairs.csv")
print("- cross_category_attack_type_records.csv")

print("\nAUDIT COMPLETE")
