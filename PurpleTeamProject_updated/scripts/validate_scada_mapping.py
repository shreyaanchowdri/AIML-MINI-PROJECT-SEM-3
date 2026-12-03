from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

FILE = ROOT / "data/raw/Attack_Dataset.csv"
OUTPUT = ROOT / "data/audit/scada_mapping_validation.csv"

df = pd.read_csv(FILE, low_memory=False)

scada = df[
    df["ID"].between(5056, 5100)
].copy()

# Candidate corrected values
candidate = pd.DataFrame({
    "ID": scada["ID"],
    "Title": scada["Title"],
    "Candidate_Target_Type": scada["Vulnerability"],
    "Candidate_Vulnerability": scada["MITRE Technique"],
    "Candidate_MITRE_Technique": scada["Impact"],
    "Candidate_Impact": scada["Detection Method"],
    "Candidate_Detection_Method": scada["Solution"],
    "Candidate_Solution": scada["Tags"],
    "Candidate_Tags": scada["Source"],
    "Candidate_Source": scada["Unnamed: 15"]
})

# Check candidate MITRE identifiers
candidate["MITRE_ID_Format_Valid"] = (
    candidate["Candidate_MITRE_Technique"]
    .astype(str)
    .str.strip()
    .str.match(r"^T\d{4}(?:\.\d{3})?$")
)

# Check whether candidate target types look like actual systems
candidate["Target_Type_Not_Obvious_Tool_List"] = (
    ~candidate["Candidate_Target_Type"]
    .astype(str)
    .str.contains(
        r"Wireshark|Scapy|ModbusPal|ModScan|pymodbus|Ettercap",
        case=False,
        regex=True
    )
)

print("=" * 70)
print("SCADA MAPPING VALIDATION")
print("=" * 70)

print(
    "Candidate MITRE identifiers matching format:",
    candidate["MITRE_ID_Format_Valid"].sum(),
    "/",
    len(candidate)
)

print(
    "Candidate target types not resembling tool lists:",
    candidate["Target_Type_Not_Obvious_Tool_List"].sum(),
    "/",
    len(candidate)
)

print("\nCandidate corrected records:")
print(candidate.head(10).to_string(index=False))

candidate.to_csv(OUTPUT, index=False)

print("\nSaved:", OUTPUT)