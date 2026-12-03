from pathlib import Path
import csv
import json
import hashlib

SOURCE = Path("data/raw/purple_team_dataset.csv")
OUTPUT = Path("data/processed")
AUDIT = Path("data/audit")

SECTIONS = {
    ("event_id", "timestamp", "attack_technique", "attack_category",
     "target_system", "success_status"): "events",

    ("response_id", "event_id", "detection_time", "response_time",
     "detection_method", "response_action", "effectiveness"): "responses",

    ("log_id", "event_id", "timestamp", "log_source",
     "log_type", "log_message"): "logs",

    ("traffic_id", "event_id", "timestamp", "source_ip",
     "destination_ip", "protocol", "port", "payload_size"): "network_traffic",

    ("metric_id", "event_id", "detection_time_seconds",
     "response_time_seconds", "false_positive_rate",
     "missed_detection_rate"): "response_metrics",
}

EXPECTED_ROWS = 10_000


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    AUDIT.mkdir(parents=True, exist_ok=True)

    if not SOURCE.exists():
        raise FileNotFoundError(SOURCE)

    original_hash = sha256(SOURCE)
    tables = {name: [] for name in SECTIONS.values()}
    headers = {}
    current_section = None
    errors = []
    previous_end_line = 0

    with SOURCE.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f)

        for row in reader:
            start_line = previous_end_line + 1
            end_line = reader.line_num
            previous_end_line = end_line

            normalized = tuple(value.strip() for value in row)

            if normalized in SECTIONS:
                current_section = SECTIONS[normalized]

                if current_section in headers:
                    errors.append(
                        f"Duplicate header for {current_section} at line {start_line}"
                    )
                    continue

                headers[current_section] = list(normalized)
                continue

            if current_section is None:
                errors.append(f"Data found before a recognized header at line {start_line}")
                continue

            expected_fields = len(headers[current_section])

            if len(row) != expected_fields:
                errors.append(
                    f"{current_section}: line {start_line}, "
                    f"expected {expected_fields} fields, found {len(row)}"
                )
                continue

            record = dict(zip(headers[current_section], row))
            record["_source_line"] = start_line
            tables[current_section].append(record)

    if errors:
        raise ValueError(
            "Parsing stopped because structural errors were found:\n"
            + "\n".join(errors[:30])
        )

    report = {
        "source_file": str(SOURCE),
        "source_sha256_before": original_hash,
        "sections": {},
        "total_data_rows": 0,
        "total_section_headers": len(headers),
        "structural_validation": "PENDING",
    }

    if set(headers) != set(SECTIONS.values()):
        raise ValueError(
            f"Expected five sections, found: {list(headers)}"
        )

    for section, records in tables.items():
        expected_header = next(
            list(header) for header, name in SECTIONS.items()
            if name == section
        )

        if headers[section] != expected_header:
            raise ValueError(f"Header mismatch in section {section}")

        if len(records) != EXPECTED_ROWS:
            raise ValueError(
                f"{section}: expected {EXPECTED_ROWS} rows, "
                f"found {len(records)}"
            )

        output_file = OUTPUT / f"purple_{section}.csv"
        fieldnames = headers[section] + ["_source_line"]

        with output_file.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(records)

        report["sections"][section] = {
            "columns": headers[section],
            "data_rows": len(records),
            "output_file": str(output_file),
            "first_source_line": records[0]["_source_line"],
            "last_source_line": records[-1]["_source_line"],
        }

        report["total_data_rows"] += len(records)

    final_hash = sha256(SOURCE)

    if original_hash != final_hash:
        raise RuntimeError("Source file hash changed during parsing.")

    report["source_sha256_after"] = final_hash
    report["source_unchanged"] = True
    report["structural_validation"] = "PASSED"

    report_path = AUDIT / "purple_dataset_parse_report.json"
    report_path.write_text(json.dumps(report, indent=4), encoding="utf-8")

    print("=" * 75)
    print("PURPLE DATASET — SECTION-AWARE PARSING REPORT")
    print("=" * 75)

    for section, details in report["sections"].items():
        print(f"\n{section.upper()}")
        print(f"  Rows: {details['data_rows']:,}")
        print(f"  Columns: {len(details['columns'])}")
        print(f"  Source lines: {details['first_source_line']}–"
              f"{details['last_source_line']}")
        print(f"  Output: {details['output_file']}")

    print("\nTOTAL DATA ROWS:", report["total_data_rows"])
    print("SOURCE FILE UNCHANGED:", report["source_unchanged"])
    print("STRUCTURAL VALIDATION:", report["structural_validation"])
    print("AUDIT REPORT:", report_path)


if __name__ == "__main__":
    main()
