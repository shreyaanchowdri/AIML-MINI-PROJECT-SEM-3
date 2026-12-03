from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/processed/Attack_Dataset_corrected.csv"
AUDIT_DIR = ROOT / "data/audit"

df = pd.read_csv(FILE, low_memory=False)

AUDIT_DIR.mkdir(parents=True, exist_ok=True)

for column in ["Category", "Attack Type"]:

    print("\n" + "=" * 75)
    print(f"LABEL VARIANT ANALYSIS: {column}")
    print("=" * 75)

    values = df[column].dropna().astype(str)

    print("Raw unique labels:", values.nunique())
    print("After strip:", values.str.strip().nunique())
    print("After strip + lowercase:",
          values.str.strip().str.lower().nunique())

    work = pd.DataFrame({
        "Original_Label": values,
        "Frequency": 1
    })

    work["Normalized_Label"] = (
        work["Original_Label"]
        .str.strip()
        .str.lower()
    )

    grouped = (
        work.groupby("Normalized_Label")
        .agg(
            Variant_Count=("Original_Label", "nunique"),
            Total_Records=("Frequency", "sum"),
            Original_Variants=(
                "Original_Label",
                lambda x: " || ".join(
                    sorted(set(repr(v) for v in x))
                )
            )
        )
        .reset_index()
    )

    collisions = grouped[
        grouped["Variant_Count"] > 1
    ].sort_values(
        ["Variant_Count", "Total_Records"],
        ascending=False
    )

    output = (
        AUDIT_DIR /
        f"{column.lower().replace(' ', '_')}_format_variants.csv"
    )

    collisions.to_csv(output, index=False)

    print("\nFormatting collision groups:",
          len(collisions))

    print("\nExamples:")
    if len(collisions):
        print(collisions.head(30).to_string(index=False))
    else:
        print("No formatting collisions detected.")

    print("\nFull report saved:", output)

print("\nLABEL VARIANT ANALYSIS COMPLETED")
