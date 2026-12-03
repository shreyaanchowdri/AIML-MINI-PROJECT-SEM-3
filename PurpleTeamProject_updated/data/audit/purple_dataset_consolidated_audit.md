# Purple Dataset — Consolidated Audit

Generated: 2026-11-07T17:27:53.800981+00:00

## Dataset overview

- Total records: 50,000
- Sections: 5
- Structural validation: PASSED
- Raw dataset unchanged: True

## Section inventory

| Section | Records | Columns |
|---|---:|---:|
| events | 10,000 | 6 |
| responses | 10,000 | 7 |
| logs | 10,000 | 6 |
| network_traffic | 10,000 | 8 |
| response_metrics | 10,000 | 6 |

## Audit conclusions

- Structural parsing: passed.
- Primary and foreign key checks: passed.
- Temporal consistency: passed.
- Taxonomy audit: six valid tactic mappings and one mismatch.
- Taxonomy enrichment: independently verified.
- Real-world provenance: not established.

## Important limitations

- Real-world provenance has not been established.
- All 10,000 log messages reduce to one normalized template.
- The event dataset has only seven attack techniques.
- The event dataset has only seven attack categories.
- The dataset contains perfectly sequential identifiers.
- Response effectiveness is not independently validated.
- Protocol-port combinations require contextual interpretation.
- Exact temporal metric agreement does not establish independent measurement.
- The dataset must not be used as the primary classifier input.

## Initial agent allocation

| Agent | Proposed use |
|---|---|
| Agent 0 | Orchestration and supporting-data validation |
| Agent 1 | No primary input from this dataset |
| Agent 2 | Limited controlled risk-assessment testing |
| Agent 3 | Workflow testing; recommendations need external validation |
| Agent 4 | Response interval and correlation testing |
| Agent 5 | Feedback-validation workflow testing |
| Agent 6 | Controlled evidence-processing tests |
| Agent 7 | Incident memory using explicitly qualified records |

## Permitted initial uses

- Controlled multi-table correlation demonstrations.
- Timestamp and response-interval calculations.
- Response evaluation workflow testing.
- Feedback validation workflow testing.
- Incident memory and retrieval demonstrations.

## Restricted uses

- Claims of real-world detection accuracy.
- Claims of operational response effectiveness.
- Training the primary attack classifier.
- Treating existing responses as verified agent feedback.
- Treating records as confirmed real-world incidents.

## Audit status

This report records structural, relational, temporal, pattern and taxonomy findings. It does not certify the dataset as real-world incident evidence.