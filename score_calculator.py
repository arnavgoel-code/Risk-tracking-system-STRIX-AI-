import os
import json
import argparse
from datetime import datetime

# Default configuration parameters (can be customized)
DEFAULT_SEVERITY_WEIGHTS = {
    "Critical": 10.0,
    "High": 7.0,
    "Medium": 4.0,
    "Low": 1.0,
    "Info": 0.2
}

DEFAULT_CATEGORY_MULTIPLIERS = {
    "auth bypass": 1.8,
    "RCE": 2.0,
    "IDOR": 1.5,
    "XSS": 1.2,
    "info-disclosure": 0.8,
    "default/other": 1.0
}

DEFAULT_POC_MULTIPLIER = 1.5
DEFAULT_NORMALIZATION_MAX = 50.0  # max_possible raw score to map to 100.0

def get_category_multiplier(vuln_type: str, multipliers: dict) -> float:
    """Returns the category multiplier for a given vulnerability type."""
    # Try direct match
    if vuln_type in multipliers:
        return multipliers[vuln_type]
    
    # Try case-insensitive substring match
    vuln_type_lower = vuln_type.lower()
    for cat, mult in multipliers.items():
        if cat.lower() in vuln_type_lower:
            return mult
            
    return multipliers.get("default/other", 1.0)

def calculate_vulnerability_score(vuln: dict, weights: dict, multipliers: dict, poc_multiplier: float) -> float:
    """Calculates the raw score of a single vulnerability."""
    severity = vuln.get("severity", "Info")
    severity_weight = weights.get(severity, weights.get("Info", 0.2))
    
    vuln_type = vuln.get("type", "default/other")
    category_mult = get_category_multiplier(vuln_type, multipliers)
    
    is_poc = vuln.get("poc_confirmed", False)
    exploitability_factor = poc_multiplier if is_poc else 1.0
    
    return severity_weight * exploitability_factor * category_mult

def determine_risk_tier(score: float) -> str:
    """Buckets a normalized 0-100 score into a risk tier."""
    if score >= 80.0:
        return "Critical"
    elif score >= 60.0:
        return "High"
    elif score >= 40.0:
        return "Medium"
    elif score >= 20.0:
        return "Low"
    else:
        return "Safe"

def calculate_risk(
    findings_data: dict, 
    weights: dict = None, 
    multipliers: dict = None, 
    poc_multiplier: float = None,
    max_possible: float = None
) -> dict:
    """
    Computes overall risk score, tier, top vulns, and remediation priority.
    """
    if weights is None:
        weights = DEFAULT_SEVERITY_WEIGHTS
    if multipliers is None:
        multipliers = DEFAULT_CATEGORY_MULTIPLIERS
    if poc_multiplier is None:
        poc_multiplier = DEFAULT_POC_MULTIPLIER
    if max_possible is None:
        max_possible = DEFAULT_NORMALIZATION_MAX

    findings = findings_data.get("findings", [])
    if not findings:
        return {
            "score": 0.0,
            "tier": "Safe",
            "total_vulns": 0,
            "top_vulns": [],
            "remediation_priority": [],
            "raw_total_score": 0.0,
            "max_possible_used": max_possible
        }

    raw_scores = []
    total_raw_score = 0.0
    
    for v in findings:
        raw_score = calculate_vulnerability_score(v, weights, multipliers, poc_multiplier)
        total_raw_score += raw_score
        raw_scores.append((v, raw_score))

    # Formula: RiskScore = min(100, (sum(raw_scores) / max_possible) * 100)
    normalized_score = min(100.0, (total_raw_score / max_possible) * 100.0)
    # Round to 1 decimal place
    normalized_score = round(normalized_score, 1)
    
    tier = determine_risk_tier(normalized_score)
    
    # Sort findings by raw score impact descending
    raw_scores_sorted = sorted(raw_scores, key=lambda x: x[1], reverse=True)
    
    # Build Top Vulns (detailed representation)
    top_vulns = []
    for vuln, raw_s in raw_scores_sorted[:5]: # top 5
        # Calculate impact on normalized score
        impact = round(min(100.0, (raw_s / max_possible) * 100.0), 1)
        top_vulns.append({
            "title": vuln.get("title"),
            "severity": vuln.get("severity"),
            "type": vuln.get("type"),
            "poc_confirmed": vuln.get("poc_confirmed"),
            "raw_score": round(raw_s, 2),
            "normalized_impact": impact,
            "file": vuln.get("file"),
            "line": vuln.get("line")
        })

    # Build Remediation Priority list (ranked by score impact if fixed)
    remediation_priority = []
    for vuln, raw_s in raw_scores_sorted:
        impact = round(min(100.0, (raw_s / max_possible) * 100.0), 1)
        remediation_priority.append({
            "title": vuln.get("title"),
            "severity": vuln.get("severity"),
            "type": vuln.get("type"),
            "poc_confirmed": vuln.get("poc_confirmed"),
            "score_reduction": impact,
            "remediation_steps": vuln.get("remediation", "Apply vendor patches and input validation."),
            "file": vuln.get("file"),
            "line": vuln.get("line")
        })

    return {
        "score": normalized_score,
        "tier": tier,
        "total_vulns": len(findings),
        "top_vulns": top_vulns,
        "remediation_priority": remediation_priority,
        "raw_total_score": round(total_raw_score, 2),
        "max_possible_used": max_possible
    }

def process_run_file(findings_filepath: str, output_dir: str = "scores") -> str:
    """Reads a findings file, calculates the score, and saves the score report."""
    if not os.path.exists(findings_filepath):
        raise FileNotFoundError(f"Findings file not found: {findings_filepath}")
        
    with open(findings_filepath, "r") as f:
        findings_data = json.load(f)
        
    report = calculate_risk(findings_data)
    
    # Enrich report metadata
    run_id = findings_data.get("run_id", "unknown_run")
    report["run_id"] = run_id
    report["timestamp"] = datetime.now().isoformat()
    report["target"] = findings_data.get("target", "unknown_target")
    report["scan_mode"] = findings_data.get("scan_mode", "unknown_mode")
    report["instructions"] = findings_data.get("instructions", "")
    
    # Save score report
    os.makedirs(output_dir, exist_ok=True)
    report_filename = f"score_report_{run_id}.json"
    report_path = os.path.join(output_dir, report_filename)
    
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
        
    return report_path

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Calculate cybersecurity risk score from Strix findings.")
    parser.add_argument("--file", help="Path to findings.json file")
    parser.add_argument("--output-dir", default="scores", help="Directory to save the score reports")
    args = parser.parse_args()
    
    if args.file:
        try:
            report_path = process_run_file(args.file, args.output_dir)
            print(f"[+] Risk scoring completed successfully.")
            print(f"[+] Score report saved to: {report_path}")
            
            # Print brief summary
            with open(report_path, "r") as f:
                rep = json.load(f)
            print(f"[*] Target: {rep['target']}")
            print(f"[*] Score: {rep['score']} ({rep['tier']})")
            print(f"[*] Total Vulnerabilities: {rep['total_vulns']}")
        except Exception as e:
            print(f"[!] Error processing score: {e}")
    else:
        parser.print_help()
