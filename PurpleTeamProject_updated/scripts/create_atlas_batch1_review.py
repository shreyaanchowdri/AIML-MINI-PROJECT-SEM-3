from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "data/audit/atlas_batch1_review_decisions.csv"

decisions = [
    (952, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Training labels are deliberately modified to influence model training."),
    (953, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Trigger-bearing samples are injected during training."),
    (954, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Noisy or corrupted samples are introduced into training data."),
    (955, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Training samples are manipulated while retaining apparently legitimate labels."),
    (956, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Targeted model behavior is induced through poisoned training data."),
    (957, "AML.T0020", "Training Data Poisoning", "PLAUSIBLE_NEEDS_REVIEW",
     "Gradient interference is described as a training-data poisoning mechanism; exact mechanism needs further review."),
    (960, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Training labels are manipulated over time in a continual-learning process."),
    (961, "AML.T0020", "Training Data Poisoning", "PLAUSIBLE_NEEDS_REVIEW",
     "Metadata is manipulated as a model input feature; confirm whether the attack is training-stage poisoning."),
    (964, "AML.T0020", "Training Data Poisoning", "PLAUSIBLE_NEEDS_REVIEW",
     "Conflicting multimodal training signals are introduced; confirm the precise poisoning mechanism."),
    (965, "AML.T0020", "Training Data Poisoning", "PLAUSIBLE_NEEDS_REVIEW",
     "Adversarial samples are injected during training to distort learned representations."),
    (967, "AML.T0020", "Training Data Poisoning", "VERIFIED",
     "Federated-learning clients submit manipulated training labels."),
    (969, "AML.T0018.000", "Poison AI Model", "PLAUSIBLE_NEEDS_REVIEW",
     "Pretrained model poisoning may involve model manipulation or supply-chain compromise; exact mechanism needs review."),
    (971, "AML.T0020", "Training Data Poisoning", "PLAUSIBLE_NEEDS_REVIEW",
     "The augmentation pipeline is compromised to manipulate training samples or labels."),
]

columns = [
    "Record_ID",
    "Selected_ATLAS_ID",
    "Selected_ATLAS_Name",
    "Human_Review_Status",
    "Review_Rationale",
    "Reviewer",
    "Review_Date",
]

df = pd.DataFrame(decisions, columns=columns[:5])
df["Reviewer"] = "Preliminary AI-assisted review"
df["Review_Date"] = "2026-11-07"

if df["Record_ID"].duplicated().any():
    raise ValueError("Duplicate record IDs found.")

if len(df) != 13:
    raise ValueError(f"Expected 13 decisions, found {len(df)}.")

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(OUTPUT, index=False)

print(f"Created: {OUTPUT}")
print(f"Decision records: {len(df)}")
print("\nStatus distribution:")
print(df["Human_Review_Status"].value_counts().to_string())
print("\nSelected mappings:")
print(df[["Record_ID", "Selected_ATLAS_ID", "Human_Review_Status"]].to_string(index=False))
print("\nOriginal dataset and candidate worksheet were not modified.")
