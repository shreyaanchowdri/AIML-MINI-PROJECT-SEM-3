# 🛡️ AI-Driven Adaptive Purple Team Cybersecurity System

An **evidence-first, multi-agent cybersecurity analysis and simulation prototype** built with Python, Streamlit, scikit-learn, and SQLite.

Given a free-text security incident description, an **8-agent pipeline** classifies attack families and operational context, estimates risk using a transparent heuristic rubric, generates threat-specific defensive recommendations, compares against historical response baselines, screens for security control gaps, logs everything to SQLite incident memory, and captures analyst feedback for human review.

> [!NOTE]
> **Prototype Disclaimer:** This is an experimental AIML academic/research prototype, **not** a production SOC platform. The Agent 1 ML classifier is marked `PROVISIONAL_EXPERIMENTAL` with `human_approval: PENDING`, and automatic model retraining is intentionally disabled.

---

## 📋 Table of Contents

- [System Architecture](#-system-architecture)
- [The Eight-Agent Pipeline](#-the-eight-agent-pipeline)
- [Quick Start: Launching the Simulation](#-quick-start-launching-the-simulation)
- [Using the Simulation UI](#-using-the-simulation-ui)
- [Repository & File Structure](#-repository--file-structure)
- [Datasets, Frameworks & ML Model](#-datasets-frameworks--ml-model)
- [Data Governance Boundaries](#-data-governance-boundaries)
- [Data Readiness & Audit Pipeline (`scripts/` & `reports/`)](#-data-readiness--audit-pipeline-scripts--reports)

---

## 🏗 System Architecture

```mermaid
flowchart TD
    Analyst["Analyst Input<br/>(Scenario Title + Description + Optional Event ID)"] --> A0["Agent 0: Orchestrator<br/>(run_pipeline)"]
    
    Primary[("Primary Dataset<br/>Attack_Dataset.csv<br/>14,133 records")] -.->|"Classifier knowledge"| A1
    Secondary[("Secondary Dataset<br/>Purple Team Tables<br/>50,000 records")] -.->|"Historical metrics"| A4
    Secondary -.->|"Supporting context"| A3

    A0 --> A1["Agent 1: Attack Intelligence<br/>(Rules + TF-IDF/LogReg ML)"]
    A0 --> A2["Agent 2: Risk Assessment<br/>(Heuristic Rubric)"]
    A0 --> A3["Agent 3: Adaptive Defense<br/>(5-Phase Recommendations)"]
    A0 --> A4["Agent 4: Response Evaluation<br/>(Historical Baselines)"]
    A0 --> A6["Agent 6: Security Gap Analysis<br/>(Control Evidence Screening)"]

    A1 --> Out["Consolidated Incident Analysis"]
    A2 --> Out
    A3 --> Out
    A4 --> Out
    A6 --> Out

    Out -->|"Store incident"| A7[("Agent 7: Incident Memory<br/>SQLite: data/purple_team_memory.db")]
    Out --> A5["Agent 5: Feedback Validation"]
    Human["Analyst Review<br/>(Actual Response + Evidence)"] --> A5
    A5 -->|"Pending human review"| A7
    A7 -.->|"Retrieve history"| A0
    A5 -.->|"Approved curation only<br/>(No auto-retrain)"| A1
```

---

## 🤖 The Eight-Agent Pipeline

All agent logic is implemented in [`agents.py`](agents.py) and orchestrated by `agents.run_pipeline(...)`.

| Agent | Name | Responsibility | Method / Data Source |
| :--- | :--- | :--- | :--- |
| **Agent 0** | **Orchestrator** | Generates a fallback title if omitted, executes Agents 1–4 and 6 in sequence, validates required output keys, and persists the result via Agent 7. | `run_pipeline()` in `agents.py` |
| **Agent 1** | **Attack Intelligence** | Detects 14 attack families (`RANSOMWARE`, `PHISHING`, `SQL_INJECTION`, `DATA_EXFILTRATION`, etc.) with per-sentence evidence status (`OBSERVED`, `SUSPECTED`, `ATTEMPTED`, `NOT_ESTABLISHED`, `RESEARCH_CONTEXT`, `MENTIONED_UNVERIFIED`), determines operational context, and runs an experimental ML activity classifier. | Keyword/context rules + `data/processed/agent1_best_model_v1.joblib` (trained only on `Attack_Dataset.csv` subset) |
| **Agent 2** | **Risk Assessment** | Computes a transparent risk score `(severity × likelihood × asset_criticality × exposure) / 5` mapped to `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`. | Keyword-inferred heuristic rubric (1–5 scale per factor; **not** CVSS) |
| **Agent 3** | **Adaptive Defense** | Produces threat-specific actions across 5 phases: **Prevention**, **Detection**, **Containment**, **Recovery**, and **Response**. | `DEFENSE_KNOWLEDGE` mapping in `agents.py` |
| **Agent 4** | **Response Evaluation** | Looks up historical detection/response timing and quality metrics for a specific `event_id` or aggregates across all records. | `data/processed/purple_response_metrics.csv` & `purple_responses.csv` (reference baselines, **not** live measurements) |
| **Agent 5** | **Feedback Validation** | Compares recommended vs. actual analyst response and checks whether supporting evidence is provided. Records feedback as `PENDING_HUMAN_REVIEW`. | `agent5_validate_feedback()` → SQLite `incident_feedback` table (**does not** auto-retrain) |
| **Agent 6** | **Security Gap Analysis** | Screens scenario text for explicit security control evidence (`EVIDENCE_PRESENT`, `GAP_CONFIRMED`, `CONFLICTING_EVIDENCE`, `REVIEW_REQUIRED`). | Keyword-based control screening (not a formal security audit) |
| **Agent 7** | **Incident Memory** | Stores and retrieves full incident JSON payloads and feedback records locally. | SQLite database at `data/purple_team_memory.db` (`incidents` & `incident_feedback` tables) |

---

## 🚀 Quick Start: Launching the Simulation

### 1. Required Tools & System Prerequisites

Before setting up the project on a new machine, make sure you have:

| Tool | Purpose | Where to Get / Check |
| :--- | :--- | :--- |
| **Python 3.10+** (tested on `3.13`) | Runs the agents, ML model, and Streamlit UI | [python.org/downloads](https://www.python.org/downloads/) — check with `python --version` |
| **pip** | Installs Python packages (included with Python) | Check with `pip --version` |
| **Git** | Clones the repository from GitHub | [git-scm.com](https://git-scm.com/) — check with `git --version` |
| **Web Browser** | Displays the Streamlit simulation (`http://localhost:8501`) | Chrome, Edge, Firefox, or Safari |

> [!NOTE]
> **No external database or Graphviz binary required:** Incident memory uses Python's built-in `sqlite3` module, and architecture diagrams render directly in the browser via Streamlit's `st.graphviz_chart`.

---

### 2. Required Python Modules

#### Core Modules (Required to Run the Simulation)
| Package | Used In | Purpose |
| :--- | :--- | :--- |
| `streamlit` | `app.py` | Interactive web dashboard and multi-page simulation UI |
| `pandas` | `app.py`, `agents.py` | Loading and querying primary/secondary CSV datasets |
| `joblib` | `agents.py` | Loading the trained ML artifact (`agent1_best_model_v1.joblib`) |
| `scikit-learn` | `agents.py` | Deserializing and running the TF-IDF + Logistic Regression classifier |

#### Additional Modules (Only Needed if Re-Running `scripts/` Data Audits)
| Package | Used In | Purpose |
| :--- | :--- | :--- |
| `numpy` | `scripts/*.py` | Numerical array operations in audit scripts |
| `pyyaml` (`yaml`) | `scripts/*.py` | Parsing MITRE ATLAS YAML files (`ATLAS-2026.09.yaml`) |

*(Standard library modules also used—`sqlite3`, `json`, `uuid`, `datetime`, `pathlib`, `re`, `csv`, `hashlib`, `ipaddress`, `shutil`, `urllib.parse`—are built into Python and need no installation.)*

---

### 3. Step-by-Step Setup & Installation (User-Friendly)

Choose your operating system/terminal below and run the commands **one block at a time**.

#### Option A: Windows — Command Prompt (`cmd`)
```bat
:: 1. Clone the repository and open the folder
git clone <your-repo-url>
cd PurpleTeamProject_updated

:: 2. Create a clean virtual environment
python -m venv venv

:: 3. Activate the virtual environment
venv\Scripts\activate.bat

:: 4. Upgrade pip and install all required modules
python -m pip install --upgrade pip
pip install streamlit pandas joblib scikit-learn numpy pyyaml

:: 5. Verify all simulation modules load properly
python -c "import streamlit, pandas, joblib, sklearn; print('All simulation modules ready!')"

:: 6. Launch the simulation
streamlit run app.py
```

#### Option B: Windows — PowerShell
```powershell
# 1. Clone the repository and open the folder
git clone <your-repo-url>
cd PurpleTeamProject_updated

# 2. Create a clean virtual environment
python -m venv venv

# 3. Activate the virtual environment
.\venv\Scripts\Activate.ps1

# 4. Upgrade pip and install all required modules
python -m pip install --upgrade pip
pip install streamlit pandas joblib scikit-learn numpy pyyaml

# 5. Verify all simulation modules load properly
python -c "import streamlit, pandas, joblib, sklearn; print('All simulation modules ready!')"

# 6. Launch the simulation
streamlit run app.py
```

#### Option C: macOS / Linux (`bash` / `zsh`)
```bash
# 1. Clone the repository and open the folder
git clone <your-repo-url>
cd PurpleTeamProject_updated

# 2. Create a clean virtual environment
python3 -m venv venv

# 3. Activate the virtual environment
source venv/bin/activate

# 4. Upgrade pip and install all required modules
python -m pip install --upgrade pip
pip install streamlit pandas joblib scikit-learn numpy pyyaml

# 5. Verify all simulation modules load properly
python -c "import streamlit, pandas, joblib, sklearn; print('All simulation modules ready!')"

# 6. Launch the simulation
streamlit run app.py
```

> [!TIP]
> **Minimal Install (Simulation Only):** If you only want to run the Streamlit app and never plan to run the `scripts/` audit files, you only need:
> ```bash
> pip install streamlit pandas joblib scikit-learn
> ```

---

### 4. Re-Launching & Stopping Later

Once you have installed the environment, you only need **two commands** whenever you come back to this project months later:

- **Windows (CMD):**
  ```bat
  cd PurpleTeamProject_updated
  venv\Scripts\activate.bat
  streamlit run app.py
  ```
- **Windows (PowerShell):**
  ```powershell
  cd PurpleTeamProject_updated
  .\venv\Scripts\Activate.ps1
  streamlit run app.py
  ```
- **macOS / Linux:**
  ```bash
  cd PurpleTeamProject_updated
  source venv/bin/activate
  streamlit run app.py
  ```

- **To stop the simulation:** Press `Ctrl + C` in the terminal window.
- **Browser URL:** If the browser does not open automatically, visit **`http://localhost:8501`**.

> [!IMPORTANT]
> Make sure `data/processed/` and `data/raw/` are intact before launching. On startup, `agents.py` loads `data/processed/agent1_best_model_v1.joblib`, and `app.py` reads CSV files from `data/raw/` and `data/processed/`. `data/purple_team_memory.db` is created automatically if it does not exist.

---

### 5. Troubleshooting Common Setup Issues

| Issue | Fix |
| :--- | :--- |
| **`python` is not recognized** (Windows) | Reinstall Python from [python.org](https://www.python.org/downloads/) and check **"Add Python to PATH"**, or try `py -m venv venv`. |
| **PowerShell script execution disabled** (`Activate.ps1` error) | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once in PowerShell, or use **Command Prompt (`cmd`)** instead. |
| **Port 8501 is already in use** | Launch on a different port: `streamlit run app.py --server.port 8502`. |
| **`FileNotFoundError` for dataset or model** | Ensure you are running `streamlit run app.py` from inside the `PurpleTeamProject_updated` root directory (not inside `scripts/` or `data/`). |

---

## 🖥️ Using the Simulation UI

The Streamlit app (`app.py`) has **5 modules** accessible from the left sidebar:

1. **Overview**
   - Displays the system architecture graph, 8-agent role descriptions, primary/secondary dataset download buttons, MITRE ATT&CK / ATLAS links, and dataset previews.
2. **Incident Analysis** *(Main Simulation)*
   - Enter an optional **Incident Title** (auto-generated if left blank) and a required **Scenario Description**.
   - Optionally enter a **Historical Event ID** (leave `0` for aggregate historical baselines).
   - Click **Run Eight-Agent Analysis** to execute the full pipeline and inspect expandable outputs for Agents 0–7.
   - Inside **Agent 5 — Feedback and Learning**, submit the actual action taken and supporting evidence to log feedback to SQLite for human review.
3. **Incident History**
   - Lists up to 100 stored incidents from `data/purple_team_memory.db` with date, activity assessment, ML candidate, score, and risk level. Select any incident to inspect its full JSON output.
4. **Dataset Insights**
   - Displays record counts across the 5 processed secondary tables and a bar chart of top historical attack categories from `purple_events_taxonomy_enriched.csv`.
5. **System Information**
   - Summarizes model metadata (`TF-IDF + Logistic Regression`, `PROVISIONAL EXPERIMENTAL`, `Human approval: PENDING`, `Automatic retraining: DISABLED`) and data governance rules.

### Example Scenarios to Test in the Simulation

Try pasting any of these into **Incident Analysis**:

- **Ransomware + Exfiltration (Critical Risk):**
  > `An employee opened a malicious email attachment on a workstation. Unusual processes appeared, the attacker stole employee credentials, moved laterally to a production database server, encrypted production files with ransomware, and sensitive data was exfiltrated to an external server.`
- **Suspected SQL Injection (Medium/High Risk):**
  > `Security monitoring detected suspicious database query patterns on an internet-facing web application suggesting a possible SQL injection attempt.`
- **Authorized Security Testing / Lab Context:**
  > `During an authorized red team assessment in a malware analysis laboratory, researchers executed a controlled ransomware sample to observe encryption behavior.`

---

## 📁 Repository & File Structure

```text
PurpleTeamProject_updated/
├── app.py                                  # Streamlit web UI (5 modules)
├── agents.py                               # 8-agent pipeline, rules, ML inference, SQLite memory
├── app.py.backup                           # Previous backup of app.py
├── agents.py.backup                        # Previous backup of agents.py
├── agents.py.pre_agent1_redesign.backup    # Pre-redesign backup of Agent 1
│
├── data/
│   ├── purple_team_memory.db               # SQLite DB for Agent 7 (incidents & feedback)
│   ├── raw/                                # Original immutable source datasets (2 files)
│   │   ├── Attack_Dataset.csv              # Primary dataset (14,133 records)
│   │   └── purple_team_dataset.csv         # Secondary dataset (50,000 rows, 5 sections)
│   ├── processed/                          # Cleaned tables & trained model artifact (10 files)
│   │   ├── agent1_best_model_v1.joblib     # Provisional TF-IDF + Logistic Regression model
│   │   ├── agent1_provisional_training_data_v1.csv
│   │   ├── Attack_Dataset_corrected.csv    # Primary dataset after SCADA alignment fix
│   │   ├── Attack_Dataset_normalized.csv   # Format-normalized primary dataset
│   │   ├── purple_events.csv               # Secondary table 1 (10,000 rows)
│   │   ├── purple_responses.csv            # Secondary table 2 (10,000 rows)
│   │   ├── purple_logs.csv                 # Secondary table 3 (10,000 rows)
│   │   ├── purple_network_traffic.csv      # Secondary table 4 (10,000 rows)
│   │   ├── purple_response_metrics.csv     # Secondary table 5 (10,000 rows)
│   │   └── purple_events_taxonomy_enriched.csv
│   ├── reference/                          # Framework snapshots (5 files)
│   │   ├── mitre_attack_v20.1/             # enterprise-attack.json, ics-attack.json, mobile-attack.json
│   │   └── mitre_atlas/                    # ATLAS-2026.09.yaml, ATLAS-latest.yaml
│   └── audit/                              # 219 CSV/JSON audit & semantic-review artifacts
│
├── reports/                                # Consolidated reports & model summaries (3 files)
│   ├── data_readiness_report.md            # Full data quality, taxonomy & readiness assessment
│   ├── agent1_training_summary_v1.json     # Provisional training split & macro-F1 summary
│   └── agent1_baseline_results_v1.json     # Baseline model evaluation results
│
└── scripts/                                # 68 Python scripts for dataset auditing, cleaning,
                                            # SCADA alignment, MITRE/ATLAS mapping & validation
```

---

## 📊 Datasets, Frameworks & ML Model

### 1. Primary Dataset — `data/raw/Attack_Dataset.csv`
- **Size:** 14,133 records.
- **Role:** Primary attack-knowledge and scenario source **exclusively for Agent 1**.
- **Audit Notes:** 45 shifted SCADA records were corrected in `Attack_Dataset_corrected.csv`, and formatting normalization was applied in `Attack_Dataset_normalized.csv`. See [`reports/data_readiness_report.md`](reports/data_readiness_report.md) for full details.

### 2. Secondary Dataset — `data/raw/purple_team_dataset.csv`
- **Size:** 50,000 rows parsed into 5 separate 10,000-row tables in `data/processed/`:
  - `purple_events.csv`
  - `purple_responses.csv`
  - `purple_logs.csv`
  - `purple_network_traffic.csv`
  - `purple_response_metrics.csv`
- **Role:** Supporting historical data for Agent 4 (response evaluation), Agent 3 context, and the **Dataset Insights** dashboard. Restricted to controlled workflow testing and demonstrations.

### 3. Reference Frameworks — `data/reference/`
- **MITRE ATT&CK v20.1:** Enterprise, ICS, and Mobile STIX JSON bundles (`data/reference/mitre_attack_v20.1/`).
- **MITRE ATLAS:** AI/ML threat taxonomy snapshots (`data/reference/mitre_atlas/`).

### 4. Agent 1 Provisional ML Model — `data/processed/agent1_best_model_v1.joblib`
From [`reports/agent1_training_summary_v1.json`](reports/agent1_training_summary_v1.json):
- **Pipeline:** TF-IDF + Logistic Regression (`best_model_by_macro_f1`: `logistic_regression`)
- **Dataset Split:** 3,131 training records / 769 testing records (2 small classes excluded)
- **Macro F1:** `0.4047`
- **Status:** `PROVISIONAL_EXPERIMENTAL` (`human_approval: PENDING`) — treated as a diagnostic candidate alongside Agent 1's rule-based attack-family and evidence-status extraction.

---

## 🛡️ Data Governance Boundaries

This project enforces strict separation between datasets and between heuristic/experimental outputs and verified operational facts:

1. **No Dataset Merging:** `Attack_Dataset.csv` (primary) and `purple_team_dataset.csv` (secondary) are never merged. Secondary data is **not** permitted as Agent 1 training or classification input.
2. **Historical vs. Current Metrics:** Agent 4 metrics are historical reference baselines from `purple_response_metrics.csv`, not live measurements of the submitted incident.
3. **Human-in-the-Loop Learning:** Agent 5 logs analyst feedback as `PENDING_HUMAN_REVIEW` in SQLite. Automatic model retraining is disabled.
4. **Evidence-First Classification:** Agent 1 distinguishes between `OBSERVED`, `SUSPECTED`, `ATTEMPTED`, `NOT_ESTABLISHED`, `RESEARCH_CONTEXT`, and `MENTIONED_UNVERIFIED` rather than treating any keyword mention as a confirmed attack.

---

## 🔍 Data Readiness & Audit Pipeline (`scripts/` & `reports/`)

The `scripts/` directory contains **68 standalone Python scripts** used during data preparation and auditing (e.g., `dataset_audit.py`, `parse_purple_dataset.py`, `correct_scada_records.py`, `normalize_format_variants.py`, `build_global_mitre_inventory.py`, `audit_atlas_cross_references.py`, `build_data_readiness_report.py`).

Their outputs are stored in `data/audit/` (219 files) and summarized in [`reports/data_readiness_report.md`](reports/data_readiness_report.md). You do **not** need to re-run these scripts to launch the simulation, as all processed outputs are already saved in `data/processed/`.
