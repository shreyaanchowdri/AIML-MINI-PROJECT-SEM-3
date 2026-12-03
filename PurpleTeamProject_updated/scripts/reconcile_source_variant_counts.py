from pathlib import Path
import pandas as pd
import re

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/audit/refined_source_provenance.csv"

df = pd.read_csv(INPUT, low_memory=False)

classes = [
    "NAMED_SOURCE_CANDIDATE_REQUIRES_VERIFICATION",
    "URL_REFERENCE_REQUIRES_VERIFICATION",
    "UNRESOLVED_SOURCE_DESCRIPTION",
    "GENERIC_PUBLICATION_DESCRIPTION",
]

df = df[df["Refined_Provenance_Class"].isin(classes)].copy()


def previous_key(value):
    if pd.isna(value):
        return ""

    value = re.sub(r"\s+", " ", str(value).strip())

    if value.lower().startswith(("http://", "https://")):
        return value.rstrip("/").lower()

    parts = sorted(
        part.strip().casefold()
        for part in value.split(",")
        if part.strip()
    )

    return " | ".join(parts)


def current_key(value):
    if pd.isna(value):
        return ()

    return tuple(sorted(
        part.strip().casefold()
        for part in re.sub(r"\s+", " ", str(value).strip()).split(",")
        if part.strip()
    ))


df["Previous_Key"] = df["Source"].apply(previous_key)
df["Current_Key"] = df["Source"].apply(current_key)

previous_groups = (
    df.groupby("Previous_Key")["Source"].nunique()
)

current_groups = (
    df.groupby("Current_Key")["Source"].nunique()
)

previous_multi = set(previous_groups[previous_groups > 1].index)
current_multi = set(current_groups[current_groups > 1].index)

print("=" * 75)
print("SOURCE VARIANT COUNT RECONCILIATION")
print("=" * 75)

print("Distinct source strings:", df["Source"].nunique())
print("Previous normalization groups:", len(previous_groups))
print("Previous multi-variant groups:", len(previous_multi))
print("Current normalization groups:", len(current_groups))
print("Current multi-variant groups:", len(current_multi))

print("\nPREVIOUS GROUPS WITH MULTIPLE VARIANTS")
print(len(previous_multi))

print("\nCURRENT GROUPS WITH MULTIPLE VARIANTS")
print(len(current_multi))

print("\nCURRENT GROUPS WITH MULTIPLE VARIANTS — EXAMPLES")

for key in list(current_multi)[:15]:
    labels = sorted(
        df.loc[df["Current_Key"] == key, "Source"].unique()
    )
    print("\n", key)
    for label in labels:
        print("  ", label)

print("\nURL SOURCE LABELS WITH TRAILING SLASH VARIANTS")

urls = df[
    df["Source"].astype(str).str.match(r"^https?://", case=False)
]

url_groups = urls.groupby("Previous_Key")

for key, group in url_groups:
    labels = sorted(group["Source"].unique())
    if len(labels) > 1:
        print("\n", key)
        for label in labels:
            print("  ", label)

print("\nAUDIT COMPLETE — NO DATA MODIFIED")
