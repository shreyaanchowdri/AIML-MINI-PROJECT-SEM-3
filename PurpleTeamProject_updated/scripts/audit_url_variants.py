from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/audit/refined_source_provenance.csv"
OUTPUT = ROOT / "data/audit/url_variant_review.csv"

df = pd.read_csv(INPUT, low_memory=False)

urls = df[
    df["Refined_Provenance_Class"]
    == "URL_REFERENCE_REQUIRES_VERIFICATION"
].copy()


def inspect_url(value):
    parsed = urlsplit(str(value).strip())

    return {
        "Original_URL": str(value).strip(),
        "Scheme": parsed.scheme,
        "Host": parsed.netloc,
        "Path": parsed.path,
        "Query": parsed.query,
        "Fragment": parsed.fragment,
    }


details = pd.DataFrame(
    urls["Source"].dropna().unique().tolist(),
    columns=["Source"]
)

parsed = details["Source"].apply(inspect_url)

for column in parsed.iloc[0].keys():
    details[column] = parsed.apply(lambda x: x[column])

# Conservative candidate key:
# lowercase scheme and hostname only.
# Preserve path, query, fragment, and trailing slash.
details["Host_Normalized_Key"] = details.apply(
    lambda row: (
        row["Scheme"].lower(),
        row["Host"].lower(),
        row["Path"],
        row["Query"],
        row["Fragment"],
    ),
    axis=1
)

host_variants = (
    details.groupby("Host_Normalized_Key")
    .agg(
        Variant_Count=("Source", "nunique"),
        Original_URLs=("Source", lambda x: " || ".join(sorted(x)))
    )
    .reset_index()
)

host_variants = host_variants[
    host_variants["Variant_Count"] > 1
]

print("=" * 75)
print("URL VARIANT REVIEW")
print("=" * 75)

print("Unique URL strings:", len(details))
print("Host-normalized variant groups:", len(host_variants))

print("\nPOTENTIAL HOST-CASE VARIANTS")

for _, row in host_variants.iterrows():
    print("\nVariants:", row["Variant_Count"])
    print(row["Original_URLs"])

# Separate trailing-slash candidates without merging them.
details["Trailing_Slash_Candidate"] = details["Path"].str.rstrip("/")

slash_groups = (
    details.groupby(
        [
            "Scheme",
            "Host",
            "Trailing_Slash_Candidate",
            "Query",
            "Fragment",
        ]
    )
    .agg(
        Variant_Count=("Source", "nunique"),
        Original_URLs=("Source", lambda x: " || ".join(sorted(x)))
    )
    .reset_index()
)

slash_groups = slash_groups[
    slash_groups["Variant_Count"] > 1
]

print("\nTRAILING-SLASH CANDIDATES")
print("Groups:", len(slash_groups))

for _, row in slash_groups.head(30).iterrows():
    print("\n", row["Original_URLs"])

details.drop(columns=["Host_Normalized_Key"]).to_csv(
    OUTPUT, index=False
)

print("\nSaved:", OUTPUT)
print("Original URLs were not modified.")
print("No URLs were automatically merged.")
print("AUDIT COMPLETE")
