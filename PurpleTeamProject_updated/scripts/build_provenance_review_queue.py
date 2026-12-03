from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/audit/refined_source_provenance.csv"
OUTPUT = ROOT / "data/audit/provenance_verification_queue.csv"

df = pd.read_csv(INPUT, low_memory=False)

review_classes = [
    "NAMED_SOURCE_CANDIDATE_REQUIRES_VERIFICATION",
    "URL_REFERENCE_REQUIRES_VERIFICATION",
    "UNRESOLVED_SOURCE_DESCRIPTION",
    "GENERIC_PUBLICATION_DESCRIPTION",
]

queue = df[
    df["Refined_Provenance_Class"].isin(review_classes)
][[
    "ID",
    "Title",
    "Category",
    "Attack Type",
    "Scenario Description",
    "Source",
    "MITRE Technique",
    "Refined_Provenance_Class",
]].copy()

queue["Verification_Status"] = "NOT_VERIFIED"
queue["Verified_Source_URL"] = ""
queue["Evidence_Reference"] = ""
queue["Reviewer_Notes"] = ""

queue = queue.sort_values(
    ["Refined_Provenance_Class", "Source", "ID"]
)

queue.to_csv(OUTPUT, index=False)

print("=" * 70)
print("PROVENANCE VERIFICATION QUEUE")
print("=" * 70)

print("Total records requiring review:", len(queue))
print("\nBreakdown:")
print(queue["Refined_Provenance_Class"].value_counts().to_string())

print("\nVerification status:")
print(queue["Verification_Status"].value_counts().to_string())

print("\nSaved:", OUTPUT)
print("Original and processed datasets remain unchanged.")
