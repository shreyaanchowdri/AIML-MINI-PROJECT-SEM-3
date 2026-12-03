from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "data/processed/Attack_Dataset_corrected.csv"

df = pd.read_csv(FILE, low_memory=False)

category_variants = [
    "Network Security",
    "Network security",
    " Mobile Security",
    "Mobile Security"
]

attack_variants = [
    "SQL Injection ",
    "SQL Injection",
    "Argument-Based Fuzzing",
    "Argument-based fuzzing",
    "Living Off The Land",
    "Living Off the Land",
    "Malicious Package Injection",
    "Malicious package injection",
    "Network Fuzzing",
    "Network fuzzing"
]

print("\nCATEGORY LABEL COUNTS")
for label in category_variants:
    count = (df["Category"] == label).sum()
    print(f"{repr(label):35} -> {count}")

print("\nATTACK TYPE LABEL COUNTS")
for label in attack_variants:
    count = (df["Attack Type"] == label).sum()
    print(f"{repr(label):40} -> {count}")

print("\nNORMALIZATION COLLISION GROUPS")
for column, labels in [
    ("Category", category_variants),
    ("Attack Type", attack_variants)
]:
    print(f"\n{column}")
    for label in labels:
        normalized = label.strip().casefold()
        group = [
            x for x in labels
            if x.strip().casefold() == normalized
        ]
        if label == group[0]:
            print(f"{[repr(x) for x in group]}")
