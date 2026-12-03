from pathlib import Path
import shutil
import pandas as pd

review_path = Path(
    "data/audit/shared_technique_compatibility_review.csv"
)
backup_path = Path(
    "data/audit/shared_technique_compatibility_review.pre_decisions.csv"
)

if not review_path.exists():
    raise FileNotFoundError(review_path)

df = pd.read_csv(review_path, dtype=str).fillna("")

required = {
    "Technique_ID",
    "Compatibility_Status",
    "Review_Rationale",
}
missing = required - set(df.columns)

if missing:
    raise ValueError(f"Missing required columns: {sorted(missing)}")

if df["Technique_ID"].duplicated().any():
    raise ValueError("Duplicate technique IDs detected. No changes made.")

decisions = {
    "T1021": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "Primary scenarios contain relevant remote-service and lateral-movement "
        "examples, but also defensive, forensic, and unrelated activities. "
        "Secondary events have broad Lateral Movement alignment but lack "
        "remote-service authentication, session, or account-level evidence."
    ),
    "T1059": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "Primary scenarios include genuine command and interpreter execution "
        "examples, alongside weaker or unrelated mappings. Secondary events "
        "are labelled Execution but provide no process, command-line, shell, "
        "or interpreter evidence."
    ),
    "T1071": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "The primary set contains relevant HTTP/S, DNS, and other C2 examples, "
        "but also unrelated and defensive scenarios. The 1,417 secondary "
        "events have Command and Control labels but generic logs and no "
        "application-protocol, DNS, beacon, or session-level evidence."
    ),
    "T1133": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "Some primary scenarios concern exposed VPNs and external remote "
        "services, while others are unrelated. Secondary events have a "
        "potentially compatible Persistence tactic label but lack VPN, "
        "remote-service authentication, connection-direction, or session "
        "evidence."
    ),
    "T1190": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "The primary set contains relevant web application exploitation "
        "scenarios but also reconnaissance, defensive, and unrelated cases. "
        "All 1,443 secondary events are labelled Initial Access, but their "
        "generic logs and network fields do not establish exploitation of "
        "a public-facing application."
    ),
    "T1486": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "The primary set contains a substantial ransomware-related core, "
        "alongside unrelated, defensive, and forensic records. Secondary "
        "events have Impact alignment but lack file-encryption, ransomware "
        "execution, ransom-note, or recovery-inhibition evidence."
    ),
    "T1566": (
        "PLAUSIBLE_NEEDS_REVIEW",
        "The primary set contains relevant phishing delivery and credential "
        "harvesting scenarios, but also unrelated and defensive records. "
        "Secondary events have Initial Access alignment but lack email "
        "headers, sender, recipient, attachment, malicious URL, or credential "
        "submission evidence."
    ),
}

actual_ids = set(df["Technique_ID"])
expected_ids = set(decisions)

if actual_ids != expected_ids:
    raise ValueError(
        "Technique set mismatch. "
        f"Missing: {sorted(expected_ids - actual_ids)}; "
        f"Unexpected: {sorted(actual_ids - expected_ids)}. "
        "No changes made."
    )

if not (df["Compatibility_Status"] == "PENDING_MANUAL_REVIEW").all():
    raise ValueError(
        "Some decisions are no longer pending. "
        "Review the file before proceeding. No changes made."
    )

if backup_path.exists():
    raise FileExistsError(
        f"Backup already exists: {backup_path}. "
        "No files changed; inspect it before proceeding."
    )

shutil.copy2(review_path, backup_path)

for technique, (status, rationale) in decisions.items():
    mask = df["Technique_ID"] == technique
    df.loc[mask, "Compatibility_Status"] = status
    df.loc[mask, "Review_Rationale"] = rationale

df.to_csv(review_path, index=False)

print("COMPATIBILITY DECISIONS RECORDED")
print("=" * 65)
print("Techniques updated:", len(decisions))
print("Status distribution:")
print(df["Compatibility_Status"].value_counts().to_string())
print("\nBackup:", backup_path)
print("Updated file:", review_path)
print("\nNo original or processed dataset was modified.")
