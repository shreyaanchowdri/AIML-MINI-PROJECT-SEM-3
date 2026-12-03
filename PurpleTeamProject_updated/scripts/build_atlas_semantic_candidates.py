from pathlib import Path
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

CANDIDATES = Path("data/audit/atlas_source_candidate_records.csv")
PRIMARY = Path("data/processed/Attack_Dataset_normalized.csv")
CATALOG = Path("data/audit/official_atlas_technique_catalog.csv")

OUTPUT = Path("data/audit/atlas_semantic_similarity_candidates.csv")
SUMMARY = Path("data/audit/atlas_semantic_similarity_summary.csv")

records = pd.read_csv(CANDIDATES).fillna("")
primary = pd.read_csv(PRIMARY).fillna("")
catalog = pd.read_csv(CATALOG).fillna("")

# Validate record identifiers before joining.
assert records["ID"].is_unique, "Duplicate candidate IDs detected."
assert primary["ID"].is_unique, "Duplicate primary dataset IDs detected."

# Retrieve original scenario descriptions from the primary dataset.
scenario_data = primary[["ID", "Scenario Description"]]

records = records.merge(
    scenario_data,
    on="ID",
    how="left",
    validate="one_to_one",
    indicator=True
)

unmatched = records[records["_merge"] != "both"]

if not unmatched.empty:
    raise ValueError(
        f"{len(unmatched)} candidate records did not match the primary dataset."
    )

records.drop(columns=["_merge"], inplace=True)

# Build scenario and catalogue text.
records["Scenario_Text"] = (
    records["Title"].astype(str) + " " +
    records["Attack Type"].astype(str) + " " +
    records["Scenario Description"].astype(str)
).str.strip()

catalog["Technique_Text"] = (
    catalog["ATLAS_Name"].astype(str) + " " +
    catalog["Description"].astype(str)
).str.strip()

all_text = (
    catalog["Technique_Text"].tolist()
    + records["Scenario_Text"].tolist()
)

vectorizer = TfidfVectorizer(
    lowercase=True,
    stop_words="english",
    ngram_range=(1, 2),
    sublinear_tf=True,
    max_features=100000
)

matrix = vectorizer.fit_transform(all_text)

catalog_matrix = matrix[:len(catalog)]
record_matrix = matrix[len(catalog):]

similarities = cosine_similarity(record_matrix, catalog_matrix)

results = []

for record_index, (_, record) in enumerate(records.iterrows()):
    ranked_indices = similarities[record_index].argsort()[::-1][:3]

    for rank, technique_index in enumerate(ranked_indices, start=1):
        technique = catalog.iloc[technique_index]

        results.append({
            "Record_ID": record["ID"],
            "Title": record["Title"],
            "Category": record["Category"],
            "Attack_Type": record["Attack Type"],
            "Scenario_Description": record["Scenario Description"],
            "Original_MITRE_Technique": record["MITRE Technique"],
            "Source": record["Source"],
            "Candidate_Rank": rank,
            "Candidate_ATLAS_ID": technique["ATLAS_ID"],
            "Candidate_ATLAS_Name": technique["ATLAS_Name"],
            "Technique_Level": technique["Technique_Level"],
            "Parent_ATLAS_ID": technique["Parent_ATLAS_ID"],
            "ATLAS_Maturity": technique["Maturity"],
            "Cosine_Similarity": round(
                float(similarities[record_index, technique_index]), 6
            ),
            "Candidate_Description": technique["Description"],
            "Review_Status": "NOT_REVIEWED"
        })

result_df = pd.DataFrame(results)

result_df.to_csv(OUTPUT, index=False)

summary = (
    result_df[result_df["Candidate_Rank"] == 1][
        ["Record_ID", "Title", "Candidate_ATLAS_ID",
         "Candidate_ATLAS_Name", "Cosine_Similarity"]
    ]
    .sort_values("Cosine_Similarity", ascending=False)
)

summary.to_csv(SUMMARY, index=False)

print("=" * 85)
print("ATLAS TF-IDF SEMANTIC CANDIDATE AUDIT")
print("=" * 85)

print("Candidate records:", len(records))
print("Successfully joined scenario descriptions:",
      records["Scenario Description"].notna().sum())
print("Official ATLAS techniques:", len(catalog))
print("Similarity comparisons:", len(records) * len(catalog))
print("Candidate rankings generated:", len(result_df))

print("\nTOP CANDIDATE PER RECORD:")
print(summary.to_string(index=False))

print("\nTOP-CANDIDATE SCORE DISTRIBUTION:")
print(
    result_df[result_df["Candidate_Rank"] == 1][
        "Cosine_Similarity"
    ].describe().round(4).to_string()
)

print("\nOUTPUT FILES:")
print(OUTPUT)
print(SUMMARY)

print("\nIMPORTANT:")
print("Similarity scores indicate textual resemblance only.")
print("No MITRE mappings were approved or changed.")
print("All candidates remain NOT_REVIEWED.")
print("=" * 85)
