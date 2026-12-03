from pathlib import Path
import re
import pandas as pd

DATA = Path("data/processed/Attack_Dataset_normalized.csv")
OUTPUT = Path("data/audit/mitre_regex_new_assignments.csv")

df = pd.read_csv(DATA, dtype=str).fillna("")

old_pattern = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
new_pattern = re.compile(r"(?<![A-Z])T\d{4}(?:\.\d{3})?(?!\d)")

old_pairs = set()
new_pairs = set()
details = []

for _, row in df.iterrows():
    text = row["MITRE Technique"]

    old_ids = set(x.upper() for x in old_pattern.findall(text))
    new_ids = set(x.upper() for x in new_pattern.findall(text))

    for technique in old_ids:
        old_pairs.add((row["ID"], technique))

    for technique in new_ids:
        new_pairs.add((row["ID"], technique))

    for match in new_pattern.finditer(text):
        technique = match.group().upper()

        if technique not in old_ids:
            pos = match.start()
            previous_char = text[pos - 1] if pos > 0 else ""

            details.append({
                "Record_ID": row["ID"],
                "Title": row["Title"],
                "Technique_ID": technique,
                "Previous_Character": previous_char,
                "Previous_Character_Type": (
                    "lowercase" if previous_char.islower()
                    else "digit" if previous_char.isdigit()
                    else "uppercase" if previous_char.isupper()
                    else "punctuation_or_start"
                ),
                "Technique_Field": text,
            })

added = new_pairs - old_pairs
removed = old_pairs - new_pairs

result = pd.DataFrame(details)
result.to_csv(OUTPUT, index=False)

print("=" * 75)
print("MITRE REGEX CHANGE AUDIT")
print("=" * 75)
print("Old assignments:", len(old_pairs))
print("New assignments:", len(new_pairs))
print("Newly recognized assignments:", len(added))
print("Removed assignments:", len(removed))
print("Detailed new matches:", len(result))

if removed:
    print("\nREMOVED ASSIGNMENTS:")
    print(sorted(removed)[:30])

print("\nPREVIOUS CHARACTER DISTRIBUTION:")
if not result.empty:
    print(result["Previous_Character_Type"].value_counts().to_string())

print("\nNEWLY RECOGNIZED ASSIGNMENTS:")
if not result.empty:
    print(
        result[[
            "Record_ID", "Title", "Technique_ID",
            "Previous_Character_Type"
        ]].to_string(index=False)
    )

print("\nSaved:", OUTPUT)
print("Source dataset unchanged.")
