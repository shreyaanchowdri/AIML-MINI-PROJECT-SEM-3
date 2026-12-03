
from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/raw/Attack_Dataset.csv"
OUTPUT = ROOT / "data/audit/scada_alignment_audit.csv"

df = pd.read_csv(FILE, low_memory=False)

scada = df[
    (df["ID"] >= 5056) &
    (df["ID"] <= 5100)
].copy()

columns = [
    "ID",
    "Title",
    "Target Type",
    "Vulnerability",
    "MITRE Technique",
    "Impact",
    "Detection Method",
    "Solution",
    "Tags",
    "Source",
    "Unnamed: 15"
]

print("=" * 80)
print("SCADA FIELD ALIGNMENT AUDIT")
print("=" * 80)

print("Records examined:", len(scada))

# Check whether the suspected pattern is consistent
checks = {
    "Target Type resembles a tool list":
        scada["Target Type"].astype(str).str.contains(
            r"Wireshark|Scapy|ModbusPal|Ettercap",
            case=False, regex=True
        ),

    "MITRE Technique contains descriptive text":
        ~scada["MITRE Technique"].astype(str).str.match(
            r"^T\d{4}(?:\.\d{3})?$",
            na=False
        ),

    "Impact resembles a MITRE identifier":
        scada["Impact"].astype(str).str.match(
            r"^T\d{4}(?:\.\d{3})?$",
            na=False
        ),

    "Extra column says Educational Simulation":
        scada["Unnamed: 15"].astype(str).eq(
            "Educational Simulation"
        )
}

print("\nPATTERN CHECKS")

for name, result in checks.items():
    print(f"{name}: {result.sum()}/{len(scada)}")

print("\nRECORD-BY-RECORD VALUES")

print(
    scada[columns].to_string(
        index=False,
        max_colwidth=65
    )
)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)

scada[columns].to_csv(OUTPUT, index=False)

print("\nAudit saved to:", OUTPUT)
print("\nSCADA alignment audit completed.")
