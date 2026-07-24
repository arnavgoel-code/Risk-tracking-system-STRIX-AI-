import os
import sqlite3
import json
from datetime import datetime, timedelta
import random

DB_DIR = "database"
DB_PATH = os.path.join(DB_DIR, "risk_history.db")

def get_connection():
    """Returns a connection to the SQLite database."""
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Initializes the database schema and seeds historical data if empty."""
    conn = get_connection()
    cursor = conn.cursor()
    
    # Create scans table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            run_id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            target TEXT NOT NULL,
            scan_mode TEXT NOT NULL,
            score REAL NOT NULL,
            tier TEXT NOT NULL,
            total_vulns INTEGER NOT NULL,
            raw_findings_json TEXT NOT NULL,
            report_json TEXT NOT NULL,
            branch TEXT,
            commit_sha TEXT
        )
    """)
    conn.commit()
    
    # Check if empty, and seed if so
    cursor.execute("SELECT COUNT(*) FROM scans")
    count = cursor.fetchone()[0]
    
    if count == 0:
        print("[*] Database is empty. Seeding historical risk score data for demonstration...")
        seed_mock_data(conn)
        
    conn.close()

def insert_scan(run_id, timestamp, target, scan_mode, score, tier, total_vulns, raw_findings_json, report_json, branch=None, commit_sha=None):
    """Inserts a new scan run into the database."""
    conn = get_connection()
    cursor = conn.cursor()
    
    # If json is passed as dict, serialize it
    if isinstance(raw_findings_json, (dict, list)):
        raw_findings_json = json.dumps(raw_findings_json)
    if isinstance(report_json, (dict, list)):
        report_json = json.dumps(report_json)
        
    cursor.execute("""
        INSERT OR REPLACE INTO scans (
            run_id, timestamp, target, scan_mode, score, tier, total_vulns, raw_findings_json, report_json, branch, commit_sha
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (run_id, timestamp, target, scan_mode, score, tier, total_vulns, raw_findings_json, report_json, branch, commit_sha))
    
    conn.commit()
    conn.close()

def get_history():
    """Fetches all scans sorted by timestamp descending."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    scans = [dict(row) for row in rows]
    conn.close()
    return scans

def get_scan_details(run_id):
    """Fetches full details for a single scan run."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM scans WHERE run_id = ?", (run_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        scan = dict(row)
        scan["raw_findings"] = json.loads(scan["raw_findings_json"])
        scan["report"] = json.loads(scan["report_json"])
        return scan
    return None

def delete_scan(run_id):
    """Deletes a scan run from the database."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT raw_findings_json FROM scans WHERE run_id = ?", (run_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return False
        
    cursor.execute("DELETE FROM scans WHERE run_id = ?", (run_id,))
    conn.commit()
    conn.close()
    
    # Also delete physical findings from strix_runs directory if they exist
    run_dir = os.path.join("strix_runs", run_id)
    if os.path.exists(run_dir):
        import shutil
        try:
            shutil.rmtree(run_dir)
        except Exception as e:
            print(f"[!] Could not remove directory {run_dir}: {e}")
            
    # Also delete corresponding report in scores/
    score_file = os.path.join("scores", f"score_report_{run_id}.json")
    if os.path.exists(score_file):
        try:
            os.remove(score_file)
        except Exception as e:
            print(f"[!] Could not remove score file {score_file}: {e}")
            
    return True

def get_stats():
    """Retrieves high level stats for the dashboard."""
    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM scans")
    total_scans = cursor.fetchone()[0]
    
    if total_scans == 0:
        conn.close()
        return {"total_scans": 0, "latest_score": 0.0, "latest_tier": "Safe", "avg_score": 0.0}
        
    cursor.execute("SELECT score, tier, timestamp FROM scans ORDER BY timestamp DESC LIMIT 1")
    latest = cursor.fetchone()
    latest_score = latest["score"] if latest else 0.0
    latest_tier = latest["tier"] if latest else "Safe"
    
    cursor.execute("SELECT AVG(score) FROM scans")
    avg_score = round(cursor.fetchone()[0], 1)
    
    conn.close()
    return {
        "total_scans": total_scans,
        "latest_score": latest_score,
        "latest_tier": latest_tier,
        "avg_score": avg_score
    }

def seed_mock_data(conn):
    """Seeds historical data showing a gradual improvement in security score."""
    cursor = conn.cursor()
    
    # Create 6 historical runs over the last 30 days
    targets = ["https://github.com/myorg/fintech-payment-gateway", "https://github.com/myorg/fintech-payment-gateway"]
    branches = ["main", "main", "main", "feature/auth-fix", "main", "main"]
    modes = ["deep", "standard", "quick", "standard", "standard", "deep"]
    
    # Build findings database for seed
    # Initial state (very vulnerable): Critical Auth Bypass, RCE, IDOR, XSS, Info Disclosure
    runs_findings = [
        # Run 1: 30 days ago (Initial main branch scan) - Score around 85 (Critical)
        [
            {"title": "SQL Injection in Login Endpoint", "type": "auth bypass", "severity": "Critical", "poc_confirmed": True, "file": "routes/auth.py", "line": 12},
            {"title": "Remote Code Execution via Uploads", "type": "RCE", "severity": "Critical", "poc_confirmed": True, "file": "utils/upload.py", "line": 45},
            {"title": "IDOR in Transactions API", "type": "IDOR", "severity": "High", "poc_confirmed": True, "file": "api/transactions.py", "line": 78},
            {"title": "Stored XSS in Feedback Form", "type": "XSS", "severity": "Medium", "poc_confirmed": False, "file": "views/feedback.html", "line": 14},
            {"title": "Plaintext AWS Secret Keys in Config", "type": "info-disclosure", "severity": "High", "poc_confirmed": False, "file": "config.py", "line": 5}
        ],
        # Run 2: 24 days ago (Weekly scheduled scan) - Plaintext keys fixed, RCE remains, etc. - Score around 72 (High)
        [
            {"title": "SQL Injection in Login Endpoint", "type": "auth bypass", "severity": "Critical", "poc_confirmed": True, "file": "routes/auth.py", "line": 12},
            {"title": "Remote Code Execution via Uploads", "type": "RCE", "severity": "Critical", "poc_confirmed": True, "file": "utils/upload.py", "line": 45},
            {"title": "IDOR in Transactions API", "type": "IDOR", "severity": "High", "poc_confirmed": True, "file": "api/transactions.py", "line": 78},
            {"title": "Stored XSS in Feedback Form", "type": "XSS", "severity": "Medium", "poc_confirmed": False, "file": "views/feedback.html", "line": 14}
        ],
        # Run 3: 18 days ago (Quick scan on PR) - RCE bypass fixed - Score around 50 (Medium)
        [
            {"title": "SQL Injection in Login Endpoint", "type": "auth bypass", "severity": "Critical", "poc_confirmed": True, "file": "routes/auth.py", "line": 12},
            {"title": "IDOR in Transactions API", "type": "IDOR", "severity": "High", "poc_confirmed": True, "file": "api/transactions.py", "line": 78},
            {"title": "Stored XSS in Feedback Form", "type": "XSS", "severity": "Medium", "poc_confirmed": False, "file": "views/feedback.html", "line": 14}
        ],
        # Run 4: 10 days ago (Feature branch scan before merging auth-fix) - Login SQLi fixed - Score around 32 (Low)
        [
            {"title": "IDOR in Transactions API", "type": "IDOR", "severity": "High", "poc_confirmed": True, "file": "api/transactions.py", "line": 78},
            {"title": "Stored XSS in Feedback Form", "type": "XSS", "severity": "Medium", "poc_confirmed": False, "file": "views/feedback.html", "line": 14},
            {"title": "Information Disclosure via Stack Trace", "type": "info-disclosure", "severity": "Low", "poc_confirmed": False, "file": "errors.py", "line": 8}
        ],
        # Run 5: 9 days ago (Merged auth-fix to main) - Score around 32 (Low)
        [
            {"title": "IDOR in Transactions API", "type": "IDOR", "severity": "High", "poc_confirmed": True, "file": "api/transactions.py", "line": 78},
            {"title": "Stored XSS in Feedback Form", "type": "XSS", "severity": "Medium", "poc_confirmed": False, "file": "views/feedback.html", "line": 14},
            {"title": "Information Disclosure via Stack Trace", "type": "info-disclosure", "severity": "Low", "poc_confirmed": False, "file": "errors.py", "line": 8}
        ],
        # Run 6: 2 days ago (Pre-release deep scan) - IDOR fixed! XSS and stack trace remain - Score around 10.4 (Safe)
        [
            {"title": "Stored XSS in Feedback Form", "type": "XSS", "severity": "Medium", "poc_confirmed": False, "file": "views/feedback.html", "line": 14},
            {"title": "Information Disclosure via Stack Trace", "type": "info-disclosure", "severity": "Low", "poc_confirmed": False, "file": "errors.py", "line": 8}
        ]
    ]

    # Import calculator inside function to avoid circular import issues
    from score_calculator import calculate_risk
    
    now = datetime.now()
    for i, findings in enumerate(runs_findings):
        days_ago = 30 - (i * 5.5)
        run_date = now - timedelta(days=days_ago)
        run_id = f"run_{run_date.strftime('%Y%m%d_%H%M%S')}_{random.randint(1000, 9999)}"
        timestamp = run_date.isoformat()
        
        target = targets[0]
        branch = branches[i]
        mode = modes[i]
        
        findings_data = {"findings": findings}
        
        # Calculate scores
        report = calculate_risk(findings_data)
        score = report["score"]
        tier = report["tier"]
        total_vulns = report["total_vulns"]
        
        # Save output findings in strix_runs
        run_dir = os.path.join("strix_runs", run_id)
        os.makedirs(run_dir, exist_ok=True)
        
        findings_full = {
            "run_id": run_id,
            "timestamp": timestamp,
            "target": target,
            "scan_mode": mode,
            "instructions": "Focus on IDOR, SQL injection, auth bypass" if i == 0 else "",
            "findings": findings
        }
        
        with open(os.path.join(run_dir, "findings.json"), "w") as f:
            json.dump(findings_full, f, indent=2)
            
        # Save score reports
        os.makedirs("scores", exist_ok=True)
        report["run_id"] = run_id
        report["timestamp"] = timestamp
        report["target"] = target
        report["scan_mode"] = mode
        
        with open(os.path.join("scores", f"score_report_{run_id}.json"), "w") as f:
            json.dump(report, f, indent=2)
            
        # Insert to SQL
        cursor.execute("""
            INSERT OR REPLACE INTO scans (
                run_id, timestamp, target, scan_mode, score, tier, total_vulns, raw_findings_json, report_json, branch, commit_sha
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            run_id, 
            timestamp, 
            target, 
            mode, 
            score, 
            tier, 
            total_vulns, 
            json.dumps(findings_full), 
            json.dumps(report), 
            branch, 
            f"c0ffee{random.randint(10000, 99999)}"
        ))
        
    conn.commit()
    print(f"[+] Successfully seeded {len(runs_findings)} historical scan runs.")

if __name__ == "__main__":
    init_db()
    print("Database manager initialized successfully.")
    stats = get_stats()
    print("Database Stats:", stats)
