from pathlib import Path
import pandas as pd

DATA = Path("data/processed")
AUDIT = Path("data/audit")

df = pd.read_csv(DATA / "purple_events.csv", dtype=str)

# Official MITRE ATT&CK Enterprise tactic associations.
official = {
    "T1021": {"Lateral Movement"},
    "T1059": {"Execution"},
    "T1071": {"Command and Control"},
    "T1133": {"Initial Access", "Persistence"},
    "T1190": {"Initial Access"},
    "T1486": {"Impact"},
    "T1566": {"Initial Access"},
}

results = []

for technique, group in df.groupby("attack_technique"):
    categories = sorted(group["attack_category"].unique())
    valid_tactics = official.get(technique)

    for category in categories:
        if valid_tactics is None:
            status = "UNKNOWN_TECHNIQUE"
        elif category in valid_tactics:
            status = "VALID_TACTIC"
        else:
            status = "TAXONOMY_MISMATCH"

        results.append({
            "Technique_ID": technique,
            "Dataset_Category": category,
            "Official_Tactics": (
                "; ".join(sorted(valid_tactics))
                if valid_tactics else ""
            ),
            "Assessment": status,
            "Record_Count": int(
                len(group[group["attack_category"] == category])
            ),
        })

result = pd.DataFrame(results)

output = AUDIT / "purple_attack_taxonomy_audit.csv"
result.to_csv(output, index=False)

print("=" * 75)
print("ATT&CK TAXONOMY VALIDATION")
print("=" * 75)
print(result.to_string(index=False))
print("\nAssessment totals:")
print(result["Assessment"].value_counts().to_string())
print("\nOutput:", output)
print("Original dataset unchanged.")
