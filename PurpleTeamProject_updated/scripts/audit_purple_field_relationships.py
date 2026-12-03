from pathlib import Path
import pandas as pd
import ipaddress
import json

DATA = Path("data/processed")
AUDIT = Path("data/audit")

events = pd.read_csv(DATA / "purple_events.csv", dtype=str)
responses = pd.read_csv(DATA / "purple_responses.csv", dtype=str)
traffic = pd.read_csv(DATA / "purple_network_traffic.csv", dtype=str)

merged = events.merge(responses, on="event_id")
merged = merged.merge(traffic, on="event_id")

report = {}

# 1. Technique-category consistency
tech_category = pd.crosstab(
    events["attack_technique"],
    events["attack_category"]
)

report["technique_category"] = {
    "unique_techniques": int(events["attack_technique"].nunique()),
    "unique_categories": int(events["attack_category"].nunique()),
    "techniques_with_multiple_categories": int(
        (tech_category.gt(0).sum(axis=1) > 1).sum()
    ),
    "categories_with_multiple_techniques": int(
        (tech_category.gt(0).sum(axis=0) > 1).sum()
    ),
    "cross_tabulation": tech_category.to_dict(),
}

# 2. Success status against response behaviour
for column in ["detection_method", "response_action"]:
    table = pd.crosstab(
        merged["success_status"],
        merged[column],
        normalize="index"
    ).round(4)

    report[f"success_vs_{column}"] = table.to_dict()

# 3. Effectiveness against attack outcome
merged["effectiveness"] = pd.to_numeric(
    merged["effectiveness"], errors="coerce"
)

report["effectiveness_by_success"] = (
    merged.groupby("success_status")["effectiveness"]
    .agg(["count", "mean", "median", "min", "max"])
    .round(3)
    .to_dict()
)

# 4. IP address validation and classification
def classify_ip(value):
    try:
        address = ipaddress.ip_address(value)
        if address.is_private:
            return "PRIVATE"
        if address.is_global:
            return "PUBLIC"
        return "OTHER_NON_GLOBAL"
    except ValueError:
        return "INVALID"

for column in ["source_ip", "destination_ip"]:
    classifications = traffic[column].apply(classify_ip)

    report[f"{column}_classification"] = {
        "counts": classifications.value_counts().to_dict(),
        "unique_addresses": int(traffic[column].nunique()),
        "invalid_addresses": int(
            (classifications == "INVALID").sum()
        ),
    }

# 5. Protocol-port plausibility screening
# These are conventional service-port expectations, not universal rules.
expected_ports = {
    "HTTP": {80},
    "HTTPS": {443},
    "SSH": {22},
    "FTP": {21},
    "RDP": {3389},
    "MYSQL": {3306},
}

traffic["port_numeric"] = pd.to_numeric(
    traffic["port"], errors="coerce"
)

def check_protocol_port(row):
    protocol = row["protocol"].upper()
    port = row["port_numeric"]

    if protocol not in expected_ports:
        return "UNASSESSED_PROTOCOL"

    if pd.isna(port):
        return "INVALID_PORT"

    if int(port) in expected_ports[protocol]:
        return "CONVENTIONAL_PORT"

    return "NON_CONVENTIONAL_PORT"

traffic["protocol_port_assessment"] = traffic.apply(
    check_protocol_port, axis=1
)

report["protocol_port_assessment"] = (
    traffic["protocol_port_assessment"].value_counts().to_dict()
)

report["protocol_port_examples"] = (
    traffic.loc[
        traffic["protocol_port_assessment"] == "NON_CONVENTIONAL_PORT",
        ["protocol", "port"]
    ]
    .drop_duplicates()
    .head(20)
    .to_dict(orient="records")
)

# 6. Save report
output = AUDIT / "purple_field_relationships_report.json"

output.write_text(
    json.dumps(report, indent=4),
    encoding="utf-8"
)

print("=" * 85)
print("PURPLE DATASET — FIELD RELATIONSHIP AUDIT")
print("=" * 85)

for section, result in report.items():
    print(f"\n{section.upper()}")
    print(json.dumps(result, indent=2))

print("\nREPORT:", output)
print("Inspection only — no source data modified.")
