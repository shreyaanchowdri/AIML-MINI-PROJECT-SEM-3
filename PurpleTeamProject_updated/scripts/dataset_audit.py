
from pathlib import Path
import hashlib
import pandas as pd
import numpy as np

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data" / "raw"
REPORT_DIR = PROJECT_ROOT / "data" / "audit"

FILE_PATH = DATA_DIR / "Attack_Dataset.csv"


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def audit_dataset(file_path):

    print("\n" + "=" * 65)
    print("PRIMARY DATASET AUDIT")
    print("=" * 65)

    if not file_path.exists():
        raise FileNotFoundError(f"Dataset not found: {file_path}")

    # File information
    print("\n[1] FILE INFORMATION")
    print("Filename:", file_path.name)
    print("Size (MB):", round(file_path.stat().st_size / (1024 * 1024), 2))
    print("SHA-256:", calculate_sha256(file_path))

    # Load dataset
    print("\n[2] LOADING DATASET")

    df = pd.read_csv(file_path, low_memory=False)

    print("Loading successful.")

    # Dimensions
    print("\n[3] DATASET DIMENSIONS")
    print("Rows:", df.shape[0])
    print("Columns:", df.shape[1])

    # Column names
    print("\n[4] COLUMN NAMES")

    for index, column in enumerate(df.columns, start=1):
        print(f"{index}. {repr(column)}")

    # Data types
    print("\n[5] DATA TYPES")
    print(df.dtypes.to_string())

    # Missing values
    print("\n[6] MISSING VALUES")

    missing = df.isnull().sum()

    missing_report = pd.DataFrame({
        "Missing_Count": missing,
        "Missing_Percentage": (
            missing / len(df) * 100
        ).round(2)
    })

    print(missing_report.to_string())

    # Duplicate records
    print("\n[7] DUPLICATE RECORDS")
    print("Fully duplicated rows:", df.duplicated().sum())

    if "ID" in df.columns:
        print("Duplicate IDs:", df["ID"].duplicated().sum())

    # Unnamed columns
    print("\n[8] UNNAMED COLUMNS")

    unnamed_columns = [
        col for col in df.columns
        if str(col).strip().lower().startswith("unnamed")
    ]

    if unnamed_columns:
        for column in unnamed_columns:
            print(
                column,
                "| Non-null values:",
                df[column].notna().sum()
            )
    else:
        print("No unnamed columns detected.")

    # Save preliminary report
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    missing_report.to_csv(
        REPORT_DIR / "attack_dataset_missing_values.csv"
    )

    print("\n[9] REPORT SAVED")
    print(REPORT_DIR / "attack_dataset_missing_values.csv")

    print("\n" + "=" * 65)
    print("AUDIT COMPLETED")
    print("=" * 65)


if __name__ == "__main__":
    audit_dataset(FILE_PATH)
