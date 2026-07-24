import unittest
import os
import json
from score_calculator import calculate_risk, calculate_vulnerability_score, determine_risk_tier

class TestRiskScoring(unittest.TestCase):
    
    def test_vulnerability_score_calculation(self):
        # Critical = 10, PoC=True (1.5x), RCE=True (2.0x) -> 10 * 1.5 * 2.0 = 30.0
        vuln = {
            "severity": "Critical",
            "type": "RCE",
            "poc_confirmed": True
        }
        weights = {"Critical": 10.0, "Info": 0.2}
        multipliers = {"RCE": 2.0, "default/other": 1.0}
        poc_multiplier = 1.5
        
        score = calculate_vulnerability_score(vuln, weights, multipliers, poc_multiplier)
        self.assertEqual(score, 30.0)

    def test_risk_tier_determination(self):
        self.assertEqual(determine_risk_tier(95.0), "Critical")
        self.assertEqual(determine_risk_tier(80.0), "Critical")
        self.assertEqual(determine_risk_tier(79.9), "High")
        self.assertEqual(determine_risk_tier(60.0), "High")
        self.assertEqual(determine_risk_tier(59.9), "Medium")
        self.assertEqual(determine_risk_tier(40.0), "Medium")
        self.assertEqual(determine_risk_tier(39.9), "Low")
        self.assertEqual(determine_risk_tier(20.0), "Low")
        self.assertEqual(determine_risk_tier(19.9), "Safe")
        self.assertEqual(determine_risk_tier(0.0), "Safe")

    def test_overall_risk_calculation(self):
        # Let's mock a scan with a few findings
        findings_data = {
            "findings": [
                {
                    "title": "SQL Injection",
                    "type": "auth bypass",
                    "severity": "Critical",
                    "poc_confirmed": True,
                    "remediation": "Use parameterized queries."
                },
                {
                    "title": "XSS vulnerability",
                    "type": "XSS",
                    "severity": "Medium",
                    "poc_confirmed": False,
                    "remediation": "Sanitize output."
                }
            ]
        }
        
        # Calculations:
        # 1. SQL Injection: severity (10) * exploitability (1.5) * category (1.8) = 27.0
        # 2. XSS: severity (4) * exploitability (1.0) * category (1.2) = 4.8
        # Total Raw: 27.0 + 4.8 = 31.8
        # Normalization with max_possible = 50.0:
        # Risk score = (31.8 / 50.0) * 100 = 63.6%
        # Tier: High
        
        report = calculate_risk(findings_data)
        
        self.assertEqual(report["total_vulns"], 2)
        self.assertEqual(report["raw_total_score"], 31.8)
        self.assertEqual(report["score"], 63.6)
        self.assertEqual(report["tier"], "High")
        self.assertEqual(len(report["remediation_priority"]), 2)
        
        # Verify order in remediation priority (SQL injection raw score 27.0 > XSS 4.8)
        self.assertEqual(report["remediation_priority"][0]["title"], "SQL Injection")
        self.assertEqual(report["remediation_priority"][1]["title"], "XSS vulnerability")

if __name__ == "__main__":
    unittest.main()
