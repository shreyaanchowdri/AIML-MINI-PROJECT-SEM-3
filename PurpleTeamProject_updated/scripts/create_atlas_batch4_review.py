from pathlib import Path
import pandas as pd

root = Path.cwd()

decisions = [
    (1572, "AML.T0020", "VERIFIED",
     "The attacker manipulates the unlabeled training pool to influence subsequent model training. This directly matches training-data poisoning."),

    (1573, "AML.T0010.002", "VERIFIED",
     "The scenario explicitly compromises the data-labeling phase by tampering with labels generated through the annotation interface. This matches the data supply-chain labeling mechanism."),

    (1574, "AML.T0020", "PLAUSIBLE_NEEDS_REVIEW",
     "Incorrect model-generated label suggestions influence human annotators. Training-data poisoning is plausible, but the scenario does not explicitly establish that accepted labels enter a subsequent training process."),

    (1577, "AML.T0020", "VERIFIED",
     "Poisoned labels enter the training set and influence future model suggestions. This directly matches training-data poisoning and feedback manipulation."),

    (1578, "AML.T0020", "VERIFIED",
     "Selective class mislabeling modifies training labels and changes the model's learned class distribution. This matches training-data poisoning."),

    (1579, "AML.T0020", "PLAUSIBLE_NEEDS_REVIEW",
     "The attacker exploits uncertainty to induce incorrect human labels. This can poison training data, but the scenario needs clearer evidence of how the labels enter the training pipeline."),

    (1580, "AML.T0020", "PLAUSIBLE_NEEDS_REVIEW",
     "Uncertain predictions are used to bias human annotation. Training-data poisoning is plausible, but the downstream incorporation of incorrect labels into training is not explicitly established."),

    (1582, "AML.T0020", "VERIFIED",
     "The scenario explicitly describes poisoning training data so the model learns biased or misleading labels. Direct match to training-data poisoning."),

    (1585, "AML.T0020", "VERIFIED",
     "Repeated injection of incorrectly labelled samples changes the learned training distribution and degrades model performance. This directly matches training-data poisoning."),

    (1588, "AML.T0043", "PLAUSIBLE_NEEDS_REVIEW",
     "Modified image inputs manipulate model perception and visual outputs. Craft Adversarial Data is plausible, but the relationship between the manipulated input and the annotation interface requires further semantic review."),

    (1591, "AML.T0020", "VERIFIED",
     "Faulty or malicious labelling rules systematically introduce noisy annotations into training data. This matches manipulation of training data and labels."),

    (1594, "", "NO_MAPPING",
     "The scenario describes blind trust in external labels or interpretations by an LLM. It does not establish a sufficiently specific ATLAS attack mechanism for a defensible mapping."),

    (1598, "", "NO_MAPPING",
     "The scenario describes an autonomous agent trusting API results and taking consequential actions. It does not specify prompt injection, tool-definition poisoning, or another sufficiently established ATLAS technique.")
]

columns = [
    "Record_ID",
    "Selected_ATLAS_ID",
    "Human_Review_Status",
    "Review_Rationale",
    "Reviewer",
    "Review_Date"
]

df = pd.DataFrame(
    decisions,
    columns=[
        "Record_ID",
        "Selected_ATLAS_ID",
        "Human_Review_Status",
        "Review_Rationale"
    ]
)
df["Reviewer"] = "Human-assisted review"
df["Review_Date"] = "2026-11-07"
df = df[columns]

output = root / "data/audit/atlas_batch4_review_decisions.csv"
df.to_csv(output, index=False)

print("BATCH 4 DECISION FILE CREATED")
print("=" * 65)
print(f"Output: {output}")
print(f"Records: {len(df)}")
print("\nStatus distribution:")
print(df["Human_Review_Status"].value_counts().to_string())
print("\nMapping distribution:")
print(df["Selected_ATLAS_ID"].replace("", "NO_MAPPING").value_counts().to_string())
