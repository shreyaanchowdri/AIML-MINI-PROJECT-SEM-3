from pathlib import Path
import pandas as pd
import re

ROOT = Path(__file__).resolve().parents[1]

INPUT = ROOT / "data/processed/Attack_Dataset_normalized.csv"
OUTPUT = ROOT / "data/audit/refined_source_provenance.csv"

df = pd.read_csv(INPUT, low_memory=False)

GENERIC_SCENARIO = {
    "realistic", "practice", "advanced", "experimental",
    "demonstration", "practical", "training",
    "community", "open source"
}

GENERIC_PUBLICATION = {
    "research papers", "research paper", "research",
    "academic research", "academic", "research-based",
    "bug bounty reports", "research reports"
}

GENERIC_SOURCE = {
    "custom", "internal", "educational",
    "real-world", "real world"
}

KNOWN_SOURCE_TERMS = [
    "owasp", "mitre", "sans", "hackerone", "portswigger",
    "github", "gitlab", "docker", "google", "openai",
    "anthropic", "microsoft", "amazon", "aws",
    "kubernetes", "terraform", "hashicorp", "sonatype",
    "openzeppelin", "consensys", "reversinglabs",
    "bugcrowd", "project zero", "armis", "dfir",
    "bleepingcomputer", "mozilla", "checkmarx",
    "fireeye", "malwarebytes", "ncc group", "snyk",
    "gitguardian", "falco", "cncf", "ethereum",
    "bitcoin", "nist", "llvm", "velociraptor",
    "exploitdb", "gtfobins", "lolbas", "chipwhisperer"
]

def classify(value):
    if pd.isna(value) or not str(value).strip():
        return "MISSING"

    original = str(value).strip()
    normalized = re.sub(r"\s+", " ", original.lower())

    if re.search(r"https?://|www\.", normalized):
        return "URL_REFERENCE_REQUIRES_VERIFICATION"

    if re.search(
        r"simulat|synthetic|fictional|controlled lab|lab setup",
        normalized
    ):
        return "SIMULATION_OR_SYNTHETIC"

    if normalized in GENERIC_SCENARIO:
        return "GENERIC_SCENARIO_DESCRIPTOR"

    if normalized in GENERIC_PUBLICATION:
        return "GENERIC_PUBLICATION_DESCRIPTION"

    if normalized in GENERIC_SOURCE:
        return "GENERIC_SOURCE_DESCRIPTION"

    if any(term in normalized for term in KNOWN_SOURCE_TERMS):
        return "NAMED_SOURCE_CANDIDATE_REQUIRES_VERIFICATION"

    if re.search(
        r"\b(docs|documentation|blog|report|labs|foundation|"
        r"manual|security team|research group)\b",
        normalized
    ):
        return "NAMED_SOURCE_CANDIDATE_REQUIRES_VERIFICATION"

    return "UNRESOLVED_SOURCE_DESCRIPTION"


df["Refined_Provenance_Class"] = df["Source"].apply(classify)

print("=" * 75)
print("REFINED SOURCE PROVENANCE AUDIT")
print("=" * 75)

print("\nCLASS COUNTS")

counts = df["Refined_Provenance_Class"].value_counts()

for label, count in counts.items():
    print(f"{label}: {count} ({count / len(df) * 100:.2f}%)")

print("\nUNRESOLVED SOURCE EXAMPLES")

unresolved = df[
    df["Refined_Provenance_Class"] == "UNRESOLVED_SOURCE_DESCRIPTION"
]

print(
    unresolved["Source"]
    .value_counts()
    .head(50)
    .to_string()
)

print("\nSAVING AUDIT")

df.to_csv(OUTPUT, index=False)

print("Saved:", OUTPUT)
print("Original dataset unchanged.")
print("AUDIT COMPLETE")
