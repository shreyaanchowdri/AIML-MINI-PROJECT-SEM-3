
from pathlib import Path
import csv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CSV_FILE = PROJECT_ROOT / "data/raw/Attack_Dataset.csv"

TARGET_IDS = {5056, 5057, 5058, 11059}

print("=" * 80)
print("RAW CSV STRUCTURE INVESTIGATION")
print("=" * 80)

with open(CSV_FILE, "r", encoding="utf-8-sig", newline="") as file:
    reader = csv.reader(file)

    header = next(reader)

    print("\nHEADER:")
    for index, column in enumerate(header):
        print(f"{index}: {column!r}")

    print("\nTARGET RECORDS:")

    for line_number, row in enumerate(reader, start=2):

        if not row:
            continue

        try:
            record_id = int(row[0])
        except (ValueError, IndexError):
            continue

        if record_id in TARGET_IDS:

            print("\n" + "-" * 80)
            print(f"CSV LINE: {line_number}")
            print(f"RECORD ID: {record_id}")
            print(f"FIELD COUNT: {len(row)}")

            for index, value in enumerate(row):
                print(f"[{index}] {value!r}")

print("\n" + "=" * 80)
print("RAW INSPECTION COMPLETED")
print("=" * 80)
