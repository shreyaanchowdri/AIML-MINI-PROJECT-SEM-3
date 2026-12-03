from pathlib import Path
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "data/audit/atlas_batch2_review_decisions.csv"

decisions = [
    (1121, "AML.T0043", "Craft Adversarial Data", "VERIFIED",
     "The scenario describes carefully crafted adversarial inputs that cause model misclassification. The selected parent technique describes the attack mechanism without assuming white-box or black-box access."),

    (1122, "AML.T0043", "Craft Adversarial Data", "VERIFIED",
     "Removing or injecting input features to induce misclassification is consistent with adversarial data crafted to cause a desired model effect."),

    (1247, "AML.T0051", "LLM Prompt Injection", "VERIFIED",
     "Malicious prompts attempt to override original model instructions and bypass safeguards."),

    (1248, "AML.T0057", "LLM Data Leakage", "PLAUSIBLE_NEEDS_REVIEW",
     "The scenario describes disclosure of user content and system instructions. System prompt extraction may instead require AML.T0056; the scenario combines both outcomes."),

    (1249, "AML.T0051", "LLM Prompt Injection", "PLAUSIBLE_NEEDS_REVIEW",
     "A malicious instruction is embedded within legitimate instructions to influence model behavior. Determine whether a more specific obfuscation technique is applicable."),

    (1250, "AML.T0080.001", "Thread", "VERIFIED",
     "Malicious instructions are introduced into conversation history and persist within the same chat thread."),

    (1251, "AML.T0051", "LLM Prompt Injection", "VERIFIED",
     "A malicious instruction is appended to user input and injected into the model context."),

    (1254, "AML.T0051", "LLM Prompt Injection", "PLAUSIBLE_NEEDS_REVIEW",
     "An upstream model output becomes downstream model input without sanitization. Confirm whether the attack is direct or indirect prompt injection in the actual API workflow."),

    (1258, "AML.T0068", "LLM Prompt Obfuscation", "VERIFIED",
     "Encoding prompt instructions using Base64, Unicode, or escape sequences to bypass detection directly matches prompt obfuscation."),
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

if len(df) != 9 or df["Record_ID"].duplicated().any():
    raise ValueError("Decision count or uniqueness validation failed.")

df.to_csv(OUTPUT, index=False)

print(f"Created: {OUTPUT}")
print(f"Decision records: {len(df)}")
print("\nStatus distribution:")
print(df["Human_Review_Status"].value_counts().to_string())
print("\nSelected mappings:")
print(df[["Record_ID", "Selected_ATLAS_ID", "Human_Review_Status"]].to_string(index=False))
print("\nOriginal dataset and candidate worksheet were not modified.")
