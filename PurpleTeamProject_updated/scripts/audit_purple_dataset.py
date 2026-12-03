from pathlib import Path
import pandas as pd
import hashlib
import json

root = Path.cwd()
source = root / "data/raw/purple_team_dataset.csv"
audit = root / "data/audit"

if not source.exists():
    raise FileNotFoundError(source)

print("PURPLE TEAM DATASET — INITIAL STRUCTURAL AUDIT")
print("=" * 70)

sha256 = hashlib.sha256(source.read_bytes()).hexdigest()
print(f"File: {source}")
print(f"Size: {source.stat().st_size:,} bytes")
print(f"SHA256: {sha256}")

# Inspect raw lines before parsing because this file contains multiple sections.
lines = source.read_text(encoding="utf-8-sig").splitlines()

print(f"\nTotal physical lines: {len(lines):,}")
print("\nSECTION HEADER INVENTORY")
print("-" * 70)

headers = []

for line_no, line in enumerate(lines, start=1):
    stripped = line.strip()
    if stripped and (
        stripped.lower().startswith("event")
        or stripped.lower().startswith("response")
        or stripped.lower().startswith("log")
        or stripped.lower().startswith("network")
    ):
        headers.append((line_no, stripped))

for line_no, header in headers:
    print(f"Line {line_no}: {header}")

print(f"\nPotential section headers found: {len(headers)}")

# Parse the file as a single CSV only for a preliminary parser assessment.
try:
    df = pd.read_csv(source, dtype=str, on_bad_lines="warn")
    print("\nSINGLE-TABLE PARSER ASSESSMENT")
    print("-" * 70)
    print(f"Rows: {len(df):,}")
    print(f"Columns: {len(df.columns)}")
    print("Column names:")
    for col in df.columns:
        print(f"  - {col}")
except Exception as exc:
    print(f"\nSingle-table parsing failed: {type(exc).__name__}: {exc}")

report = {
    "file": str(source),
    "sha256": sha256,
    "size_bytes": source.stat().st_size,
    "physical_lines": len(lines),
    "potential_section_headers": [
        {"line": n, "header": h} for n, h in headers
    ],
}

output = audit / "purple_dataset_initial_audit.json"
output.write_text(json.dumps(report, indent=2), encoding="utf-8")

print("\n" + "=" * 70)
print(f"Initial audit metadata saved: {output}")
print("No source data modified.")
