from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "data/audit/atlas_batch3_review_decisions.csv"

decisions = [
    (1501, "AML.T0059", "Erode Dataset Integrity", "PLAUSIBLE_NEEDS_REVIEW",
     "Manipulation of missing or corrupted dataset portions can erode dataset integrity. The specific fairness-degradation objective requires further semantic review."),

    (1502, "AML.T0018.000", "Poison AI Model", "PLAUSIBLE_NEEDS_REVIEW",
     "Model manipulation is a possible explanation for misleading attribution outputs, but the scenario does not specify the manipulation mechanism. This is a manually selected candidate outside the generated top three."),

    (1506, "AML.T0024.001", "Invert AI Model", "VERIFIED",
     "The scenario describes reconstructing sensitive training information through controlled model queries and explanation probing."),

    (1509, "AML.T0063", "Discover AI Model Outputs", "PLAUSIBLE_NEEDS_REVIEW",
     "The attacker analyzes model explanation outputs to discover bias. The official technique concerns discovery of model outputs, but does not explicitly describe explainability-based bias analysis."),

    (1512, "AML.T0018.000", "Poison AI Model", "PLAUSIBLE_NEEDS_REVIEW",
     "The scenario describes poisoning the model or its explanations to manipulate attribution results. The exact attack mechanism remains ambiguous. This is a manually selected candidate outside the generated top three."),

    (1516, "AML.T0018.000", "Poison AI Model", "PLAUSIBLE_NEEDS_REVIEW",
     "The model is trained with a backdoor trigger. Model poisoning is the broader mechanism; misleading SHAP/LIME attribution is an additional effect."),

    (1518, "AML.T0024.002", "Extract AI Model", "VERIFIED",
     "Repeated explainability queries are used to reconstruct a functional surrogate model, matching the model extraction objective."),
]

columns = [
    "Record_ID",
    "Selected_ATLAS_ID",
    "Selected_ATLAS_Name",
    "Human_Review_Status",
    "Review_Rationale",
]

df = pd.DataFrame(decisions, columns=columns)
df["Reviewer"] = "Preliminary AI-assisted review"
df["Review_Date"] = "2026-11-07"

if len(df) != 7 or df["Record_ID"].duplicated().any():
    raise ValueError("Decision count or uniqueness validation failed.")

df.to_csv(OUTPUT, index=False)

print(f"Created: {OUTPUT}")
print(f"Decision records: {len(df)}")
print("\nStatus distribution:")
print(df["Human_Review_Status"].value_counts().to_string())
print("\nSelected mappings:")
print(df[["Record_ID", "Selected_ATLAS_ID", "Human_Review_Status"]].to_string(index=False))
print("\nOriginal dataset and candidate worksheet were not modified.")
