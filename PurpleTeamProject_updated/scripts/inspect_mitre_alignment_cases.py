from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/mitre_alignment_cases_review.csv"

df = pd.read_csv(INPUT, low_memory=False)

mask = df["Source"].astype(str).str.contains(
    "attack.mitre.org", case=False, na=False
)
records = df.loc[mask].copy()

pattern = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

def ids(value):
    return sorted(set(x.upper() for x in pattern.findall(str(value))))

def url_ids(source):
    found = set()
    urls = re.findall(r"https?://[^\s,;)\]]+", str(source))

    for url in urls:
        url = url.rstrip(".,;")
        if "attack.mitre.org" not in url.lower():
            continue

        match = re.search(
            r"/techniques/(T\d{4}(?:/\d{3})?)/?",
            url,
            re.I
        )
        if match:
            found.add(match.group(1).upper().replace("/", "."))

    return sorted(found)

records["Field_IDs"] = records["MITRE Technique"].apply(ids)
records["URL_IDs"] = records["Source"].apply(url_ids)

records["Status"] = records.apply(
    lambda r:
        "EXACT" if set(r["Field_IDs"]) == set(r["URL_IDs"])
        else "PARTIAL" if set(r["Field_IDs"]) & set(r["URL_IDs"])
        else "NO_OVERLAP" if r["URL_IDs"]
        else "NO_SPECIFIC_URL",
    axis=1
)

selected = records[
    (records["ID"] == 9720) |
    (records["Status"] == "PARTIAL")
].copy()

columns = [
    "ID", "Title", "Category", "Attack Type",
    "Scenario Description", "MITRE Technique",
    "Field_IDs", "URL_IDs", "Source", "Status"
]

print("=" * 75)
print("MITRE ALIGNMENT CASE INSPECTION")
print("=" * 75)

print("\nID 9720 — COMPLETE RECORD")
print(
    selected[selected["ID"] == 9720][columns]
    .to_string(index=False)
)

print("\nPARTIAL MATCHES — FIRST 25")
print(
    selected[selected["Status"] == "PARTIAL"][columns]
    .head(25)
    .to_string(index=False)
)

selected[columns].to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
