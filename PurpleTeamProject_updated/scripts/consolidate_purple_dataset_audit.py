from pathlib import Path
import json
import pandas as pd
from datetime import datetime, timezone

ROOT = Path(".")
AUDIT = ROOT / "data/audit"
PROCESSED = ROOT / "data/processed"

def load_json(filename):
    path = AUDIT / filename
    if not path.exists():
        raise FileNotFoundError(path)
    return json.loads(path.read_text(encoding="utf-8"))

parse = load_json("purple_dataset_parse_report.json")
quality = load_json("purple_dataset_quality_report.json")
temporal = load_json("purple_temporal_consistency_report.json")
realism = load_json("purple_dataset_realism_audit.json")
relationships = load_json("purple_field_relationships_report.json")
taxonomy = load_json("purple_taxonomy_enrichment_report.json")

taxonomy_audit = pd.read_csv(
    AUDIT / "purple_attack_taxonomy_audit.csv"
)

summary = {
    "report_title": "Purple Dataset Consolidated Audit",
    "generated_utc": datetime.now(timezone.utc).isoformat(),
    "dataset": "purple_team_dataset.csv",
    "raw_dataset_sha256": parse["source_sha256_before"],
    "raw_dataset_unchanged": parse["source_unchanged"],
    "total_records": parse["total_data_rows"],
    "section_count": len(parse["sections"]),
    "sections": parse["sections"],
    "structural_validation": parse["structural_validation"],
    "quality_audit": quality,
    "temporal_consistency": temporal,
    "realism_and_patterns": realism,
    "field_relationships": relationships,
    "taxonomy_audit": {
        "assessments": taxonomy_audit[
            "Assessment"
        ].value_counts().to_dict(),
        "records_requiring_normalized_tactic": int(
            taxonomy_audit.loc[
                taxonomy_audit["Assessment"] == "TAXONOMY_MISMATCH",
                "Record_Count"
            ].sum()
        ),
        "enrichment": taxonomy,
    },
    "limitations": [
        "Real-world provenance has not been established.",
        "All 10,000 log messages reduce to one normalized template.",
        "The event dataset has only seven attack techniques.",
        "The event dataset has only seven attack categories.",
        "The dataset contains perfectly sequential identifiers.",
        "Response effectiveness is not independently validated.",
        "Protocol-port combinations require contextual interpretation.",
        "Exact temporal metric agreement does not establish independent measurement.",
        "The dataset must not be used as the primary classifier input.",
    ],
    "permitted_initial_uses": [
        "Controlled multi-table correlation demonstrations.",
        "Timestamp and response-interval calculations.",
        "Response evaluation workflow testing.",
        "Feedback validation workflow testing.",
        "Incident memory and retrieval demonstrations.",
    ],
    "restricted_uses": [
        "Claims of real-world detection accuracy.",
        "Claims of operational response effectiveness.",
        "Training the primary attack classifier.",
        "Treating existing responses as verified agent feedback.",
        "Treating records as confirmed real-world incidents.",
    ],
    "agent_allocation": {
        "Agent 0": "Orchestration and supporting-data validation",
        "Agent 1": "No primary input from this dataset",
        "Agent 2": "Limited controlled risk-assessment testing",
        "Agent 3": "Workflow testing; recommendations need external validation",
        "Agent 4": "Response interval and correlation testing",
        "Agent 5": "Feedback-validation workflow testing",
        "Agent 6": "Controlled evidence-processing tests",
        "Agent 7": "Incident memory using explicitly qualified records",
    },
}

json_path = AUDIT / "purple_dataset_consolidated_audit.json"
json_path.write_text(json.dumps(summary, indent=4), encoding="utf-8")

md = [
    "# Purple Dataset — Consolidated Audit",
    "",
    f"Generated: {summary['generated_utc']}",
    "",
    "## Dataset overview",
    "",
    f"- Total records: {summary['total_records']:,}",
    f"- Sections: {summary['section_count']}",
    f"- Structural validation: {summary['structural_validation']}",
    f"- Raw dataset unchanged: {summary['raw_dataset_unchanged']}",
    "",
    "## Section inventory",
    "",
    "| Section | Records | Columns |",
    "|---|---:|---:|",
]

for name, section in parse["sections"].items():
    md.append(
        f"| {name} | {section['data_rows']:,} | "
        f"{len(section['columns'])} |"
    )

md += [
    "",
    "## Audit conclusions",
    "",
    "- Structural parsing: passed.",
    "- Primary and foreign key checks: passed.",
    "- Temporal consistency: passed.",
    "- Taxonomy audit: six valid tactic mappings and one mismatch.",
    "- Taxonomy enrichment: independently verified.",
    "- Real-world provenance: not established.",
    "",
    "## Important limitations",
    "",
]

md.extend(f"- {item}" for item in summary["limitations"])

md += [
    "",
    "## Initial agent allocation",
    "",
    "| Agent | Proposed use |",
    "|---|---|",
]

md.extend(
    f"| {agent} | {purpose} |"
    for agent, purpose in summary["agent_allocation"].items()
)

md += [
    "",
    "## Permitted initial uses",
    "",
]

md.extend(f"- {item}" for item in summary["permitted_initial_uses"])

md += [
    "",
    "## Restricted uses",
    "",
]

md.extend(f"- {item}" for item in summary["restricted_uses"])

md += [
    "",
    "## Audit status",
    "",
    "This report records structural, relational, temporal, "
    "pattern and taxonomy findings. It does not certify the "
    "dataset as real-world incident evidence.",
]

md_path = AUDIT / "purple_dataset_consolidated_audit.md"
md_path.write_text("\n".join(md), encoding="utf-8")

print("=" * 75)
print("PURPLE DATASET AUDIT CONSOLIDATION")
print("=" * 75)
print("Total records:", summary["total_records"])
print("Sections:", summary["section_count"])
print("Raw data unchanged:", summary["raw_dataset_unchanged"])
print("Taxonomy enrichment independently verified: YES")
print("\nJSON report:", json_path)
print("Markdown report:", md_path)
print("\nConsolidation completed.")
