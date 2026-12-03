from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/url_variant_record_details.csv"

df = pd.read_csv(INPUT, low_memory=False)

urls = df[
    df["Source"].astype(str).str.match(
        r"^https?://", case=False
    )
].copy()

urls["URL_Path_Key"] = urls["Source"].apply(
    lambda x: (
        urlsplit(str(x)).scheme.lower(),
        urlsplit(str(x)).netloc.lower(),
        urlsplit(str(x)).path.rstrip("/"),
        urlsplit(str(x)).query,
        urlsplit(str(x)).fragment,
    )
)

groups = urls.groupby("URL_Path_Key")

rows = []

for key, group in groups:
    if group["Source"].nunique() <= 1:
        continue

    for _, record in group.iterrows():
        rows.append({
            "URL_Group_Key": str(key),
            "Original_Source": record["Source"],
            "ID": record["ID"],
            "Title": record["Title"],
            "Category": record["Category"],
            "Scenario_Description": record["Scenario Description"],
            "MITRE_Technique": record["MITRE Technique"],
        })

result = pd.DataFrame(rows)

if not result.empty:
    result = result.sort_values(
        ["URL_Group_Key", "Original_Source", "ID"]
    )

result.to_csv(OUTPUT, index=False)

print("=" * 75)
print("URL VARIANT RECORD INSPECTION")
print("=" * 75)

print("URL variant groups:", result["URL_Group_Key"].nunique()
      if not result.empty else 0)

print("Affected records:", len(result))

if not result.empty:
    for key, group in result.groupby("URL_Group_Key"):
        print("\n" + "-" * 70)
        print("GROUP:", key)

        for _, row in group.iterrows():
            print(f'\nID: {row["ID"]}')
            print("Source:", row["Original_Source"])
            print("Title:", row["Title"])
            print("Category:", row["Category"])
            print("MITRE:", row["MITRE_Technique"])
            print("Description:", row["Scenario_Description"])

print("\nSaved:", OUTPUT)
print("Original source URLs unchanged.")
print("AUDIT COMPLETE")
