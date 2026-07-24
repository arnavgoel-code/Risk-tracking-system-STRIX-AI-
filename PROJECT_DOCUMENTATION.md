# 🛡️ Project Documentation: Strix-Based Security Risk Scoring System

Welcome to the comprehensive technical documentation for the **Strix-Based Security Risk Scoring System**. This document outlines the project architecture, mathematical scoring engine, SQLite database schema, user interface functionalities, vulnerability database structures, and CI/CD automated risk gates.

---

## 1. Executive Summary
Traditional vulnerability scanners output flat lists of static findings, resulting in alert fatigue and lack of clear risk context. This project solves this by wrapping **Strix AI agents** (which execute dynamic scans and confirm vulnerabilities with verified Proofs-of-Concept) inside a **quantitative scoring framework** and **interactive Streamlit UI**. 

This system:
1. Translates raw scanner findings into a **0–100 normalized risk score**.
2. Tracks historical security posture trends across branches, commits, and scans.
3. Automatically guides developers to fix the most high-impact bugs first through a **Remediation Planner**.
4. Serves as a **CI/CD gatekeeper** to block high-risk code merges.

---

## 2. Technical Stack & Directory Layout
The application is built completely on top of a lightweight, highly responsive Python backend coupled with a minimal black-and-white neobrutalist Streamlit frontend.

```
risk-scoring/
├── app.py                  # Main Streamlit UI (tabs, plots, simulator, forms)
├── score_calculator.py     # Risk Scoring Engine CLI & core API logic
├── db_manager.py           # SQLite database interface & pre-seeded metrics
├── strix_wrapper.py        # Strix CLI runner & high-fidelity simulator
├── test_scoring.py         # Unit testing suite for mathematical validation
├── README.md               # Quick-start developer guide
├── PROJECT_DOCUMENTATION.md# [This File] Full systems documentation
├── database/
│   └── risk_history.db     # SQLite database storing scan runs
├── strix_runs/             # Stores raw Strix findings JSON outputs
├── scores/                 # Stores calculated JSON score reports
└── .github/workflows/
    └── strix-scan.yml      # CI/CD pull request risk gate workflow
```

---

## 3. Detailed Data Flow Architecture

```mermaid
graph TD
    A[Source Code / Repo / Path] -->|Scan Target| B[strix_wrapper.py]
    B -->|Live CLI Run / Simulation| C[strix_runs/findings.json]
    C -->|Parse Findings| D[score_calculator.py]
    D -->|Weighted Algorithm| E[scores/score_report.json]
    E -->|Write scan entry| F[db_manager.py]
    F -->|SQLite database| G[database/risk_history.db]
    G -->|Query stats & history| H[app.py]
    H -->|Streamlit Dashboard| I[Web UI / Browser]
```

### 3.1 Data Flow Timeline:
1. **Trigger**: A user initiates a scan from the UI or a developer creates a GitHub Pull Request.
2. **Scanner Execution**: The wrapper (`strix_wrapper.py`) receives details. It runs either a high-fidelity simulator or triggers Strix agents in headless mode.
3. **Findings Generation**: Raw JSON findings (vulnerability details, category types, and Proof-of-Concepts) are output to `strix_runs/<run_id>/findings.json`.
4. **Scoring Engine**: `score_calculator.py` parses the findings, applies the weighted formula (incorporating severity, exploitability, and category multipliers), and saves a score report to `scores/score_report_<run_id>.json`.
5. **Database Logging**: `db_manager.py` inserts the metrics and reports into the SQLite database file (`database/risk_history.db`).
6. **UI Refresh**: The dashboard queries the database to update the history charts, metric cards, and remediation planning checklist.

---

## 4. Architectural Components Detail

### 4.1 Scanner Wrapper & Simulator (`strix_wrapper.py`)
Strix AI agents validate static analysis findings by attempting to execute safe, non-destructive dynamic exploits. If successful, the agent records a verified **Proof-of-Concept (PoC)**. The wrapper supports:
1. **Simulate Mode (Default)**: Generates highly realistic vulnerabilities based on the chosen mode (`quick`, `standard`, `deep`) and custom focus instructions (e.g. IDOR, SQLi). 
2. **Live CLI Mode**: Spawns a subprocess running `strix -n --target <target> --scan-mode <mode>` with env configurations (`STRIX_LLM` and `LLM_API_KEY`). If the live command succeeds, it parses its outputs. If it fails (due to lack of API key or CLI binary), it gracefully falls back to simulation mode so testing remains uninterrupted.

### 4.2 Quantitative Risk Scoring Engine (`score_calculator.py`)
This engine translates findings into a standard **Risk Score** using a weighted formula.

#### Severity Weights ($W_{sev}$)
- **Critical**: `10.0`
- **High**: `7.0`
- **Medium**: `4.0`
- **Low**: `1.0`
- **Info**: `0.2`

#### Exploitability Multiplier ($M_{exp}$)
- **PoC Confirmed**: `1.5x` (vulnerabilities that Strix has successfully executed)
- **PoC Unconfirmed**: `1.0x` (vulnerabilities that represent theoretical flaws without working PoCs)

#### OWASP Category Multipliers ($M_{cat}$)
- **Remote Code Execution (RCE)**: `2.0x` (Maximum severity due to system takeover risk)
- **Auth Bypass**: `1.8x` (Allows complete access bypass)
- **Insecure Direct Object Reference (IDOR)**: `1.5x` (Allows access to unauthorized records)
- **Cross-Site Scripting (XSS)**: `1.2x` (Represents client-side attack surfaces)
- **Information Disclosure**: `0.8x` (Leaks data, but does not allow active write/execute operations)
- **Default/Others**: `1.0x`

#### Mathematical Formulas
For each vulnerability $i$, the raw score $S_i$ is calculated as:
$$S_i = W_{sev} \times M_{exp} \times M_{cat}$$

The overall raw score is the sum of raw vulnerability scores:
$$\text{Total Raw Score} = \sum_{i=1}^{N} S_i$$

To scale this value to a user-facing 0–100 range, we normalize it using a customizable divisor ($Max_{possible}$):
$$\text{Final Risk Score} = \min\left(100.0, \frac{\text{Total Raw Score}}{Max_{possible}} \times 100.0\right)$$

*By default, $Max_{possible}$ is set to `50.0`. This ensures that a single Critical RCE with a PoC (Raw score = $10 \times 1.5 \times 2.0 = 30$) or two High vulnerabilities can accurately push the risk into High/Critical levels.*

### 4.3 Database Manager (`db_manager.py`)
Integrates the backend logic with SQLite (`database/risk_history.db`).
- **Seeded Scans Chronology**:
  - **30 Days Ago**: Run 1 (main branch). Score: `85.0` (Critical). Findings: SQLi, RCE, IDOR, XSS, AWS Secret Key leakage.
  - **24 Days Ago**: Run 2 (weekly). Score: `72.0` (High). AWS keys fixed.
  - **18 Days Ago**: Run 3 (PR scan). Score: `50.0` (Medium). RCE fixed.
  - **10 Days Ago**: Run 4 (feature/auth-fix). Score: `32.0` (Low). SQLi login fixed.
  - **9 Days Ago**: Run 5 (merged to main). Score: `32.0` (Low).
  - **2 Days Ago**: Run 6 (pre-release deep). Score: `11.2` (Safe). IDOR fixed.

---

## 5. Vulnerability Library Reference Guide

The following table documents the simulated vulnerability profiles generated by the Strix agent:

| Vulnerability Title | Severity | Type Category | Multiplier | Exploitability | Detailed Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SQL Injection in User Authentication** | Critical | `auth bypass` | 1.8x | PoC Validated (1.5x) | Use parameterized SQL queries or ORMs. Never construct raw SQL strings using user input. |
| **Remote Code Execution via File Upload** | Critical | `RCE` | 2.0x | PoC Validated (1.5x) | Restrict extensions, validate magic numbers, store files outside web root, disable execution. |
| **IDOR in User Profiles** | High | `IDOR` | 1.5x | PoC Validated (1.5x) | Implement ownership validation check before returning resource profiles by ID. |
| **Stored XSS in Comments Section** | Medium | `XSS` | 1.2x | Unconfirmed (1.0x) | Escape and sanitize all input strings rendered in HTML/DOM context. |
| **Hardcoded AWS Access Keys** | High | `info-disclosure` | 0.8x | Unconfirmed (1.0x) | Remove plaintext keys from code. Load credentials via environment variables or Secrets Managers. |
| **Path Traversal in Static Server** | High | `IDOR` | 1.5x | PoC Validated (1.5x) | Use `os.path.abspath` to resolve target files and verify they reside within the root directory. |
| **Information Disclosure via Stack Trace** | Low | `info-disclosure` | 0.8x | Unconfirmed (1.0x) | Implement global error interceptors that mask raw database and system exceptions. |

---

## 6. Detailed Walkthrough of User Interface (B&W Neobrutalist Theme)

### 6.1 Command Dashboard (Tab 1)
- Displays four large metrics cards representing current stats.
- Renders an interactive Plotly line chart. Hovering over nodes shows details about past scan scores.
- Renders a severity breakdown pie chart.
- Includes a scrollable grid displaying filename, category, and line details for every active finding.

### 6.2 Scan Console (Tab 2)
- Input field to define folder/repo targets.
- Dropdown to select scan modes (Quick, Standard, Deep).
- Custom guidance instruction box to direct agents.
- Slider widgets to toggles simulation vs. live scan execution.
- Pressing **"Start Scanning Target"** triggers the wrapper, computes the score, logs it to SQLite, and updates the database.

### 6.3 Remediation Planner (Tab 3)
- Lists all active vulnerabilities sorted by score impact (e.g. fixing SQLi drops score by 27.0 points, fixing XSS drops it by 4.8 points).
- Shows expandable guidance cards for each vulnerability containing file path, line numbers, and custom remediation instructions.
- Includes checkboxes next to each vulnerability. Checking them updates the **Remediation Simulator** dynamically. This simulates the risk level and updates the gauge indicator to help developers visualize their updated risk profile before committing the fix.

### 6.4 Compliance Reports (Tab 4)
- Allows selecting historical scans from a dropdown.
- Maps findings to **OWASP Top 10**, **SOC 2 Type II**, and **PCI DSS 4.0** requirements.
- Generates an auditor-ready HTML compliance attestation report.
- Features a **"Download Audit Report (HTML)"** button for exporting printable reports.

### 6.5 Scoring Configuration (Tab 5)
- Sliders to customize severity weights, category multipliers, PoC multipliers, and normalization scales.
- Contains an **"Apply & Recalculate Historical Databases"** trigger. Pressing this updates the scoring models and instantly recalculates the risk score for all historical database entries!

---

## 7. CI/CD Integration Details (`strix-scan.yml`)
The template workflow under `.github/workflows/strix-scan.yml` runs on every Pull Request:
1. Triggers on PR code checkouts.
2. Runs a diff-scoped Strix scan: `strix -n --target ./ --scan-mode diff --diff-base origin/main`.
3. Runs the scoring engine: `python score_calculator.py --file <findings>`
4. Gathers scoring outputs and posts a formatted markdown table directly as a Pull Request comment.
5. Enforces a **Risk Gate**: If the score is equal to or greater than **60.0 (High Risk)**, the build pipeline fails and blocks merging.

---

## 8. Verification and Testing
To verify the accuracy of the risk engine calculations, run the unit test suite:

```bash
python3 -m unittest test_scoring.py
```

### Tests Covered:
- **Individual Vuln Scores**: Confirms that a Critical RCE with a PoC correctly evaluates to `30.0` (base weight 10 * PoC 1.5 * Category 2.0).
- **Risk Tiering**: Validates boundary cases for Critical ($\ge 80$), High ($\ge 60$), Medium ($\ge 40$), Low ($\ge 20$), and Safe ($< 20$).
- **Overall Calculation & Ranking**: Simulates multiple findings, verifies the division and capping logic, and ensures remediation priorities are sorted correctly by impact.
