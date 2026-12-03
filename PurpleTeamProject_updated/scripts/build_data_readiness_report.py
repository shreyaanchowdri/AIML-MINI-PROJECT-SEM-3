from pathlib import Path
import json
import pandas as pd

ROOT = Path(".")
AUDIT = ROOT / "data/audit"
REPORTS = ROOT / "reports"

REPORTS.mkdir(exist_ok=True)

def read_csv(name):
    path = AUDIT / name
    if not path.exists():
        raise FileNotFoundError(path)
    return pd.read_csv(path, dtype=str).fillna("")

# Load validated review outputs
compat = read_csv("shared_technique_compatibility_review.csv")
atlas = read_csv("atlas_master_review_decisions.csv")
mitre = read_csv("global_mitre_inventory.csv")
purple = json.loads(
    (AUDIT / "purple_dataset_consolidated_audit.json").read_text()
)

expected = {
    "T1021": (31, 1454),
    "T1059": (239, 1435),
    "T1071": (73, 1417),
    "T1133": (27, 1401),
    "T1190": (196, 1443),
    "T1486": (51, 1429),
    "T1566": (69, 1421),
}

# Independently verify shared-technique counts against source inventories.
primary_inventory = pd.read_csv(
    AUDIT / "shared_technique_primary_scenario_inventory.csv",
    dtype=str
)
secondary_events = pd.read_csv(
    ROOT / "data/processed/purple_events_taxonomy_enriched.csv",
    dtype=str
)

for technique, (expected_primary, expected_secondary) in expected.items():
    primary_count = (
        primary_inventory["Technique_ID"].str.strip() == technique
    ).sum()
    secondary_count = (
        secondary_events["attack_technique"].str.strip() == technique
    ).sum()

    if primary_count != expected_primary:
        raise ValueError(
            f"{technique}: primary count mismatch "
            f"({primary_count} != {expected_primary})"
        )

    if secondary_count != expected_secondary:
        raise ValueError(
            f"{technique}: secondary count mismatch "
            f"({secondary_count} != {expected_secondary})"
        )

if len(primary_inventory) != 686:
    raise ValueError("Primary assignment total is not 686.")

if primary_inventory["Record_ID"].nunique() != 672:
    raise ValueError("Unique primary record total is not 672.")

if len(secondary_events) != 10000:
    raise ValueError("Secondary event total is not 10000.")

print("Source count validation: PASSED")

if len(compat) != 7:
    raise ValueError("Compatibility review must contain exactly seven rows.")

if set(compat["Compatibility_Status"]) != {"PLAUSIBLE_NEEDS_REVIEW"}:
    raise ValueError("Unexpected compatibility status.")

if compat["Technique_ID"].duplicated().any():
    raise ValueError("Duplicate compatibility technique IDs.")

if len(atlas) != 42 or atlas["Record_ID"].duplicated().any():
    raise ValueError("ATLAS master review does not contain 42 unique records.")

if len(mitre) != 15254:
    raise ValueError("Global MITRE inventory count differs from audited value.")

lines = [
    "# Purple Team Project — Consolidated Data Readiness Report",
    "",
    "## 1. Purpose and scope",
    "",
    "This report consolidates dataset preparation, quality, taxonomy, "
    "provenance, framework-reference, and cross-dataset compatibility findings.",
    "It is a data-readiness assessment, not a claim of model performance "
    "or operational cybersecurity effectiveness.",
    "",
    "## 2. Dataset roles",
    "",
    "### Primary dataset — Attack_Dataset.csv",
    "",
    "- 14,133 records.",
    "- Used as the primary scenario source for Agent 1.",
    "- Requires further taxonomy, label-quality, provenance, and semantic "
    "mapping controls before supervised model training.",
    "- The original raw file remains unchanged.",
    "",
    "### Secondary dataset — purple_team_dataset.csv",
    "",
    "- 50,000 data rows across five sections: events, responses, logs, "
    "network traffic, and response metrics.",
    "- Not permitted as primary classifier input.",
    "- Suitable for controlled correlation, response-interval, workflow, "
    "feedback-validation, and incident-memory demonstrations.",
    "- Real-world provenance and independent measurement are not established.",
    "",
    "## 3. Primary dataset audit findings",
    "",
    "- Structural audit identified 45 shifted SCADA records, which were "
    "corrected in a separate processed copy and independently validated.",
    "- A separate anomaly at record 11059 remains unresolved.",
    "- Formatting normalization corrected nine cells without changing "
    "record identity or unrelated columns.",
    "- Category and Attack Type labels are highly fragmented and mix "
    "different taxonomy levels.",
    "- Source descriptions are not equivalent to verified provenance.",
    "- The global MITRE inventory contains 15,254 record-technique "
    "assignments across 773 distinct identifiers.",
    "- The inventory has 274 assignments associated with identifiers "
    "not found in the current catalogue snapshot; these remain documented "
    "exceptions and were not automatically corrected.",
    "- ATLAS source review covered 42 candidate records: 22 VERIFIED, "
    "18 PLAUSIBLE_NEEDS_REVIEW, and 2 NO_MAPPING. These are internal "
    "preliminary review decisions, not external endorsement.",
    "",
    "## 4. Secondary dataset audit findings",
    "",
    "- Five sections were parsed independently with no skipped rows.",
    "- Each section contains 10,000 rows.",
    "- Structural, missing-value, duplicate-key, timestamp, and numeric "
    "checks passed.",
    "- Cross-table event references and temporal interval checks passed.",
    "- Logs reduce to one normalized message template.",
    "- The dataset contains only seven attack techniques.",
    "- Exact temporal and metric consistency does not establish independent "
    "real-world measurement.",
    "- Its use is restricted to controlled workflow testing and demonstrations.",
    "",
    "## 5. Cross-dataset compatibility",
    "",
    "| Technique | Primary records | Secondary events | Review decision |",
    "|---|---:|---:|---|",
]

for technique, (primary_count, secondary_count) in expected.items():
    row = compat[compat["Technique_ID"] == technique]
    if len(row) != 1:
        raise ValueError(f"Missing or duplicate compatibility row: {technique}")

    lines.append(
        f"| {technique} | {primary_count} | {secondary_count} | "
        f"{row.iloc[0]['Compatibility_Status']} |"
    )

lines += [
    "",
    "- Primary total: 686 technique assignments across 672 unique records.",
    "- Secondary total: 10,000 events.",
    "- Shared technique coverage: seven identifiers.",
    "- Compatibility decisions are cautious because broad tactic alignment "
    "does not prove technique-specific evidence.",
    "- The two datasets must remain separate; shared identifiers support "
    "controlled comparison, not record-level corroboration.",
    "",
    "## 6. Agent-level data allocation",
    "",
    "| Agent | Permitted initial data role |",
    "|---|---|",
    "| Agent 0 — Orchestrator | Validate inputs, schemas, references, and workflow outputs |",
    "| Agent 1 — Attack Intelligence | Primary Attack_Dataset scenarios only |",
    "| Agent 2 — Risk Assessment | Controlled risk-rubric testing; validate assumptions |",
    "| Agent 3 — Adaptive Defense | Recommendation workflow testing; external evidence needed |",
    "| Agent 4 — Response Evaluation | Secondary timestamps, response intervals, and correlation demos |",
    "| Agent 5 — Feedback Validation | Test validation workflow; do not treat synthetic responses as verified feedback |",
    "| Agent 6 — Security Gap Analysis | Process supplied evidence with explicit evidence limitations |",
    "| Agent 7 — Incident Memory | Store qualified incidents, evidence references, and approved outputs |",
    "",
    "## 7. Readiness decision",
    "",
    "**Primary classifier training: NOT APPROVED YET.**",
    "",
    "Before training Agent 1, the project still requires a defensible target "
    "taxonomy, record-level label eligibility rules, scenario-text quality "
    "checks, provenance qualification, leakage prevention, and a "
    "reproducible train/validation/test strategy.",
    "",
    "**Secondary dataset: APPROVED FOR LIMITED CONTROLLED WORKFLOW TESTING.**",
    "",
    "It is not approved for primary classifier training, real-world detection "
    "accuracy claims, or operational response-effectiveness claims.",
    "",
    "## 8. Next development phase",
    "",
    "1. Finalize the primary classification target and label hierarchy.",
    "2. Define inclusion, exclusion, and uncertain-label rules.",
    "3. Audit text quality and potential train/test leakage.",
    "4. Establish baseline models and evaluation metrics.",
    "5. Implement Agent 1 using only the approved primary dataset.",
    "6. Implement and integrate Agents 0 and 2–7 incrementally.",
    "7. Run unit, integration, adversarial, and evidence-traceability tests.",
    "",
    "## 9. Audit boundary",
    "",
    "Passing structural and consistency checks does not certify semantic "
    "correctness, source authenticity, real-world representativeness, "
    "or operational effectiveness. All such claims require separate evidence.",
    "",
]

output = REPORTS / "data_readiness_report.md"
output.write_text("\n".join(lines), encoding="utf-8")

print("DATA READINESS REPORT CREATED")
print("=" * 65)
print("Compatibility decisions:", len(compat))
print("ATLAS reviewed records:", len(atlas))
print("MITRE inventory assignments:", len(mitre))
print("Secondary dataset audit:", "loaded")
print("Report:", output)
print("\nTraining readiness: NOT APPROVED YET")
print("No source datasets modified.")
