from pathlib import Path
from urllib.parse import urlparse
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/mitre_url_technique_alignment.csv"

df = pd.read_csv(INPUT, low_memory=False)

mitre_records = df[
    df["Source"].astype(str).str.contains(
        "attack.mitre.org",
        case=False,
        na=False
    )
].copy()

technique_pattern = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

def extract_techniques(value):
    return sorted({
        item.upper()
        for item in technique_pattern.findall(str(value))
    })

def extract_mitre_url_techniques(source):
    found = set()

    for url in re.findall(r"https?://[^\s,;)\]]+", str(source)):
        url = url.rstrip(".,;")

        if "attack.mitre.org" not in url.lower():
            continue

        path = urlparse(url).path

        match = re.search(
            r"/techniques/(T\d{4}(?:/\d{3})?)/?",
            path,
            re.I
        )

        if match:
            technique = match.group(1).upper().replace("/", ".")
            found.add(technique)

    return sorted(found)

def classify(row):
    field_ids = set(extract_techniques(row["MITRE Technique"]))
    url_ids = set(extract_mitre_url_techniques(row["Source"]))

    if not url_ids:
        return "NO_SPECIFIC_MITRE_TECHNIQUE_URL"

    if not field_ids:
        return "URL_HAS_TECHNIQUE_FIELD_MISSING"

    if field_ids == url_ids:
        return "EXACT_SET_MATCH"

    if field_ids.intersection(url_ids):
        return "PARTIAL_OVERLAP"

    return "NO_OVERLAP"

mitre_records["Technique_Field_IDs"] = mitre_records[
    "MITRE Technique"
].apply(lambda x: "; ".join(extract_techniques(x)))

mitre_records["MITRE_URL_IDs"] = mitre_records[
    "Source"
].apply(lambda x: "; ".join(extract_mitre_url_techniques(x)))

mitre_records["Alignment_Status"] = mitre_records.apply(
    classify,
    axis=1
)

print("=" * 75)
print("MITRE URL–TECHNIQUE ALIGNMENT AUDIT")
print("=" * 75)

print("Records:", len(mitre_records))

print("\nALIGNMENT DISTRIBUTION")
print(
    mitre_records["Alignment_Status"]
    .value_counts()
    .to_string()
)

print("\nSAMPLE RECORDS WITH NO OVERLAP")

sample = mitre_records[
    mitre_records["Alignment_Status"] == "NO_OVERLAP"
][[
    "ID",
    "Title",
    "MITRE Technique",
    "MITRE_URL_IDs",
    "Source"
]].head(30)

print(sample.to_string(index=False))

mitre_records.to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
