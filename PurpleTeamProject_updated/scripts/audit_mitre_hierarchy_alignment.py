from pathlib import Path
import re
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/mitre_hierarchy_alignment.csv"

df = pd.read_csv(INPUT, low_memory=False)

records = df[
    df["Source"].astype(str).str.contains(
        "attack.mitre.org", case=False, na=False
    )
].copy()

pattern = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

def extract_ids(value):
    return set(x.upper() for x in pattern.findall(str(value)))

def extract_url_ids(source):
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

    return found

def classify(row):
    field_ids = row["Field_IDs"]
    url_ids = row["URL_IDs"]

    if not url_ids:
        return "NO_SPECIFIC_MITRE_TECHNIQUE_URL"

    if not field_ids:
        return "URL_HAS_TECHNIQUE_FIELD_MISSING"

    if field_ids == url_ids:
        return "EXACT_SET_MATCH"

    # A URL to a parent technique can cover a listed sub-technique.
    if all(
        any(
            field_id == url_id or field_id.startswith(url_id + ".")
            for url_id in url_ids
        )
        for field_id in field_ids
    ):
        return "URL_PARENT_COVERS_FIELD"

    # The field contains a parent while the URL identifies a sub-technique.
    if all(
        any(
            url_id == field_id or url_id.startswith(field_id + ".")
            for field_id in field_ids
        )
        for url_id in url_ids
    ):
        return "FIELD_PARENT_OF_URL"

    if field_ids.intersection(url_ids):
        return "PARTIAL_OVERLAP"

    return "NO_OVERLAP"

records["Field_IDs"] = records["MITRE Technique"].apply(extract_ids)
records["URL_IDs"] = records["Source"].apply(extract_url_ids)

records["Alignment_Status"] = records.apply(classify, axis=1)

records["Field_IDs"] = records["Field_IDs"].apply(
    lambda x: "; ".join(sorted(x))
)
records["URL_IDs"] = records["URL_IDs"].apply(
    lambda x: "; ".join(sorted(x))
)

print("=" * 75)
print("MITRE HIERARCHY-AWARE ALIGNMENT AUDIT")
print("=" * 75)

print("Records:", len(records))

print("\nALIGNMENT DISTRIBUTION")
print(records["Alignment_Status"].value_counts().to_string())

print("\nHIERARCHY MATCH EXAMPLES")
print(
    records[
        records["Alignment_Status"].isin([
            "URL_PARENT_COVERS_FIELD",
            "FIELD_PARENT_OF_URL"
        ])
    ][[
        "ID", "Title", "MITRE Technique",
        "Field_IDs", "URL_IDs", "Alignment_Status"
    ]].head(20).to_string(index=False)
)

print("\nREMAINING NO-OVERLAP RECORDS")
print(
    records[records["Alignment_Status"] == "NO_OVERLAP"][[
        "ID", "Title", "MITRE Technique",
        "Field_IDs", "URL_IDs", "Source"
    ]].to_string(index=False)
)

records.to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
