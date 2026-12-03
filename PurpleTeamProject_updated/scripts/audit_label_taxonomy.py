from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/processed/Attack_Dataset_corrected.csv"
AUDIT_DIR = ROOT / "data/audit"

AUDIT_DIR.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(FILE, low_memory=False)

print("=" * 80)
print("FULL DATASET LABEL TAXONOMY AUDIT")
print("=" * 80)

# --------------------------------------------------
# 1. Basic label statistics
# --------------------------------------------------

for column in ["Category", "Attack Type"]:
    values = df[column].astype("string").str.strip()

    print(f"\n{column.upper()} STATISTICS")
    print("-" * 60)
    print("Total records:", len(values))
    print("Missing values:", values.isna().sum())
    print("Unique raw labels:", values.nunique())
    print("Blank strings:", values.eq("").sum())

# --------------------------------------------------
# 2. Category frequency
# --------------------------------------------------

category_counts = (
    df["Category"]
    .astype("string")
    .str.strip()
    .value_counts(dropna=False)
)

category_counts.rename_axis("Category").reset_index(
    name="Record_Count"
).to_csv(
    AUDIT_DIR / "category_frequency.csv",
    index=False
)

print("\nTOP 30 CATEGORY LABELS")
print(category_counts.head(30).to_string())

# --------------------------------------------------
# 3. Attack Type frequency
# --------------------------------------------------

attack_counts = (
    df["Attack Type"]
    .astype("string")
    .str.strip()
    .value_counts(dropna=False)
)

attack_counts.rename_axis("Attack_Type").reset_index(
    name="Record_Count"
).to_csv(
    AUDIT_DIR / "attack_type_frequency.csv",
    index=False
)

print("\nTOP 30 ATTACK TYPE LABELS")
print(attack_counts.head(30).to_string())

# --------------------------------------------------
# 4. Category path analysis
# --------------------------------------------------

categories = (
    df["Category"]
    .dropna()
    .astype(str)
    .str.strip()
)

root_categories = categories.str.split("→").str[0].str.strip()

root_counts = root_categories.value_counts()

root_counts.rename_axis("Root_Category").reset_index(
    name="Record_Count"
).to_csv(
    AUDIT_DIR / "category_root_frequency.csv",
    index=False
)

print("\nROOT CATEGORY STATISTICS")
print("Unique root categories:", root_categories.nunique())
print(root_counts.head(30).to_string())

# --------------------------------------------------
# 5. Category and Attack Type relationships
# --------------------------------------------------

relationship = pd.crosstab(
    df["Category"].fillna("MISSING"),
    df["Attack Type"].fillna("MISSING")
)

relationship.to_csv(
    AUDIT_DIR / "category_attack_type_crosstab.csv"
)

print("\nCATEGORY-ATTACK TYPE RELATIONSHIP")
print("Category rows:", relationship.shape[0])
print("Attack Type columns:", relationship.shape[1])

# --------------------------------------------------
# 6. Most common label combinations
# --------------------------------------------------

combinations = (
    df.groupby(
        ["Category", "Attack Type"],
        dropna=False
    )
    .size()
    .reset_index(name="Record_Count")
    .sort_values("Record_Count", ascending=False)
)

combinations.to_csv(
    AUDIT_DIR / "category_attack_type_combinations.csv",
    index=False
)

print("\nTOP 30 CATEGORY-ATTACK TYPE COMBINATIONS")
print(combinations.head(30).to_string(index=False))

# --------------------------------------------------
# 7. Very rare Attack Type labels
# --------------------------------------------------

rare = attack_counts[attack_counts <= 5]

print("\nRARE ATTACK TYPE LABELS")
print("Labels occurring 5 times or fewer:", len(rare))
print(rare.head(50).to_string())

print("\n" + "=" * 80)
print("TAXONOMY AUDIT COMPLETED")
print("Reports saved under:", AUDIT_DIR)
print("=" * 80)
