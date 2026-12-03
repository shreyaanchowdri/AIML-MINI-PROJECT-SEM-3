from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/processed"
AUDIT = ROOT / "data/audit"

primary = pd.read_csv(
    AUDIT / "shared_technique_primary_scenario_inventory.csv",
    dtype=str
).fillna("")

secondary = pd.read_csv(
    DATA / "purple_events_taxonomy_enriched.csv",
    dtype=str
).fillna("")

catalog = pd.read_csv(
    AUDIT / "official_mitre_technique_catalog.csv",
    dtype=str
).fillna("")

catalog["Technique_ID"] = catalog["Technique_ID"].str.upper()
secondary["attack_technique"] = (
    secondary["attack_technique"].str.strip().str.upper()
)

techniques = sorted(set(primary["Technique_ID"]))

rows = []

for technique in techniques:
    p = primary[primary["Technique_ID"] == technique]
    s = secondary[secondary["attack_technique"] == technique]

    official = catalog[catalog["Technique_ID"] == technique]

    if official.empty:
        official_name = "NOT FOUND"
        official_description = ""
        official_domains = ""
    else:
        official_name = official.iloc[0]["Name"]
        official_description = official.iloc[0]["Description"]
        official_domains = official.iloc[0]["Domains"]

    rows.append({
        "Technique_ID": technique,
        "Official_Name": official_name,
        "Official_Description": official_description,
        "Official_Domains": official_domains,
        "Primary_Record_Count": len(p),
        "Primary_Categories": " | ".join(
            sorted(p["Category"].unique())
        ),
        "Primary_Scenario_Examples": " | ".join(
            p["Title"].drop_duplicates().head(8)
        ),
        "Secondary_Event_Count": len(s),
        "Secondary_Categories": " | ".join(
            sorted(s["attack_category"].unique())
        ),
        "Secondary_Validated_Tactics": " | ".join(
            sorted(s["validated_attack_tactic"].unique())
        ),
        "Secondary_Target_Systems": " | ".join(
            sorted(s["target_system"].unique())
        ),
        "Secondary_Success_Count": int(
            s["success_status"].str.lower().eq("true").sum()
        ),
        "Secondary_Failure_Count": int(
            s["success_status"].str.lower().eq("false").sum()
        ),
        "Compatibility_Status": "PENDING_MANUAL_REVIEW",
        "Review_Rationale": "",
    })

result = pd.DataFrame(rows)

output = AUDIT / "shared_technique_compatibility_review.csv"
result.to_csv(output, index=False)

print("=" * 85)
print("SHARED TECHNIQUE COMPATIBILITY REVIEW")
print("=" * 85)
print("Techniques reviewed:", len(result))
print("Primary records:", primary["Record_ID"].nunique())
print("Secondary events:", len(secondary))
print("All reviews pending:",
      result["Compatibility_Status"].eq(
          "PENDING_MANUAL_REVIEW"
      ).all())

print("\nREVIEW OVERVIEW:")
print(
    result[[
        "Technique_ID",
        "Official_Name",
        "Primary_Record_Count",
        "Secondary_Event_Count",
        "Compatibility_Status"
    ]].to_string(index=False)
)

print("\nOUTPUT:", output)
print("No source datasets or existing decisions modified.")
