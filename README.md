# 🛡️ Strix-Based Risk Scoring System & Dashboard

An interactive cybersecurity risk scoring system and compliance reporting dashboard. It leverages **Strix AI agents** (with high-fidelity simulator fallback) to perform security scans, processes the findings through a customizable risk-scoring engine, and renders an executive command dashboard.

---

## 🚀 Getting Started

### 1. Installation

Ensure you have Python 3.10+ installed. In your terminal, navigate to this project folder:

```bash
cd /Users/anuraggoel/.gemini/antigravity/scratch/risk-scoring
```

Install the dependencies:

```bash
pip install streamlit plotly pandas
```

### 2. Run the Dashboard

Start the Streamlit application:

```bash
streamlit run app.py
```

Streamlit will automatically launch in your browser (typically at `http://localhost:8501`).

---

## 📁 Project Folder Structure

- `app.py`: Streamlit frontend dashboard (visualizations, command center, compliance generator, remediation planner).
- `score_calculator.py`: Risk scoring engine (severity weights, category multipliers, PoC validation multipliers, and normalization).
- `db_manager.py`: SQLite database interface for historical scan tracking and metric summaries.
- `strix_wrapper.py`: Strix CLI execution wrapper with high-fidelity mock/simulation scanner.
- `database/`: Stores the SQLite database file (`risk_history.db`).
- `strix_runs/`: Stores raw findings outputs from Strix scans.
- `scores/`: Stores computed structured JSON risk reports.
- `reports/`: Folder for generated compliant attestation reports.
- `.github/workflows/strix-scan.yml`: CI/CD risk-gate template.

---

## 📊 Risk Scoring Algorithm

We implement a weighted formula inspired by CVSS and OWASP Risk Rating:

$$\text{Risk Score} = \min\left(100.0, \frac{\sum (\text{Severity Weight} \times \text{Exploitability Factor} \times \text{Category Multiplier})}{\text{Max Possible Raw Score}} \times 100.0\right)$$

### Weights & Multipliers

- **Severity Weight**: Critical (10), High (7), Medium (4), Low (1), Info (0.2).
- **Exploitability Factor**: `1.5x` if Strix validates a dynamic Proof-Of-Concept (PoC), `1.0x` otherwise.
- **OWASP Category Multiplier**: Remote Code Execution (2.0x), Auth Bypass (1.8x), IDOR (1.5x), XSS (1.2x), Info Disclosure (0.8x), others (1.0x).
- **Normalization Factor**: Default `50.0`. Fully customizable in the configuration panel.

### Risk Tiers
- **Critical**: 80 - 100
- **High**: 60 - 79
- **Medium**: 40 - 59
- **Low**: 20 - 39
- **Safe**: 0 - 19

---

## 🛠️ Running Automated Tests

Run the test suite to verify scoring engine calculations:

```bash
python3 -m unittest test_scoring.py
```
