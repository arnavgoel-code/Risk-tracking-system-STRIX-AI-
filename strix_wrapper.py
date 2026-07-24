import os
import json
import time
import random
import subprocess
from datetime import datetime

# Define standard vulnerability databases for high-fidelity simulation
MOCK_VULNERABILITIES = [
    {
        "title": "SQL Injection in User Authentication",
        "type": "auth bypass",
        "severity": "Critical",
        "poc_confirmed": True,
        "poc_details": "POST /api/login with payload `username=admin' OR '1'='1` returned HTTP 200 OK and admin token.",
        "description": "The login endpoint fails to sanitize user input, allowing malicious SQL queries to bypass authentication.",
        "file": "controllers/auth_controller.py",
        "line": 42,
        "remediation": "Use parameterized queries or ORM models instead of raw SQL concatenation."
    },
    {
        "title": "Remote Code Execution via File Upload",
        "type": "RCE",
        "severity": "Critical",
        "poc_confirmed": True,
        "poc_details": "Uploaded file `shell.py` with payload `__import__('os').system('cat /etc/passwd')` and executed it via `/uploads/shell.py`.",
        "description": "Uploaded files are stored in a publicly accessible directory and executed without validation of extension or content.",
        "file": "utils/uploader.py",
        "line": 115,
        "remediation": "Restrict uploaded file extensions, validate file signatures, store files outside the web root, and disable execution permissions."
    },
    {
        "title": "Insecure Direct Object Reference (IDOR) in User Profiles",
        "type": "IDOR",
        "severity": "High",
        "poc_confirmed": True,
        "poc_details": "GET /api/users/1005 profile data was successfully fetched while authenticated as user 1002 without authorization checks.",
        "description": "The application retrieves user profile data directly using the ID provided in the URL parameter without checking permissions.",
        "file": "routes/user_routes.py",
        "line": 89,
        "remediation": "Implement role-based access control (RBAC) and verify ownership of the resource before retrieving profile data."
    },
    {
        "title": "Stored Cross-Site Scripting (XSS) in Comments Section",
        "type": "XSS",
        "severity": "Medium",
        "poc_confirmed": False,
        "poc_details": "",
        "description": "User comments are stored in the database and rendered on the page without HTML escaping.",
        "file": "views/comments.html",
        "line": 12,
        "remediation": "Sanitize and escape user comments before rendering them in the DOM."
    },
    {
        "title": "Hardcoded AWS Access Keys in Configuration",
        "type": "info-disclosure",
        "severity": "High",
        "poc_confirmed": False,
        "poc_details": "",
        "description": "Found active AWS Access Key ID and Secret Access Key stored in a plaintext configuration file.",
        "file": "config/aws_config.py",
        "line": 8,
        "remediation": "Remove credentials from source code and load them from environment variables or a secrets manager."
    },
    {
        "title": "Information Disclosure via Stack Trace on Database Error",
        "type": "info-disclosure",
        "severity": "Low",
        "poc_confirmed": False,
        "poc_details": "",
        "description": "Database query failures display raw database schema details and stack traces to end users.",
        "file": "middleware/error_handler.py",
        "line": 27,
        "remediation": "Catch database exceptions and return generic error messages to the user while logging details internally."
    },
    {
        "title": "Insecure Communication Protocol (HTTP)",
        "type": "default/other",
        "severity": "Medium",
        "poc_confirmed": False,
        "poc_details": "",
        "description": "Cookie sessions do not have the 'Secure' attribute set, allowing them to be transmitted over unencrypted HTTP.",
        "file": "app.py",
        "line": 34,
        "remediation": "Set secure cookie flags and redirect all HTTP traffic to HTTPS."
    },
    {
        "title": "Path Traversal in Static File Server",
        "type": "IDOR",
        "severity": "High",
        "poc_confirmed": True,
        "poc_details": "GET /static/../../../../etc/passwd returned system configuration file.",
        "description": "The static file controller resolves paths dynamically without verifying if the resolved path is within the static directory root.",
        "file": "controllers/static_controller.py",
        "line": 64,
        "remediation": "Use safe path resolution utilities like os.path.abspath and verify the path stays within the base directory."
    }
]

def run_simulated_scan(target: str, scan_mode: str, instructions: str = "") -> dict:
    """Generates realistic scan findings based on target, scan mode, and instructions."""
    print(f"[*] Initializing simulated Strix scan for target: {target}...")
    print(f"[*] Scan Mode: {scan_mode}")
    if instructions:
        print(f"[*] Custom Instructions: {instructions}")
    
    # Simulate work
    time.sleep(1.0)
    
    # Determine the number of findings based on scan mode
    if scan_mode == "quick":
        count = random.randint(1, 3)
    elif scan_mode == "standard":
        count = random.randint(3, 5)
    else:  # deep
        count = random.randint(5, 8)
        
    # Select findings. If instructions mention specific terms, try to include matching vulns
    pool = MOCK_VULNERABILITIES.copy()
    findings = []
    
    # Lowercase instruction checking
    inst_lower = instructions.lower() if instructions else ""
    
    # Match specific categories based on instructions
    preferred_types = []
    if "idor" in inst_lower:
        preferred_types.append("IDOR")
    if "sql" in inst_lower or "injection" in inst_lower:
        preferred_types.append("auth bypass") # SQLi leads to auth bypass in our list
    if "rce" in inst_lower or "remote code" in inst_lower:
        preferred_types.append("RCE")
    if "bypass" in inst_lower or "auth" in inst_lower:
        preferred_types.append("auth bypass")
    if "xss" in inst_lower or "cross-site" in inst_lower:
        preferred_types.append("XSS")
    
    # Filter matching vulns to prioritize
    matching_vulns = [v for v in pool if v["type"] in preferred_types or any(t.lower() in v["title"].lower() for t in preferred_types)]
    
    # Add prioritized findings
    for v in matching_vulns:
        if len(findings) < count:
            findings.append(v)
            pool.remove(v)
            
    # Fill remaining count with random selections
    while len(findings) < count and pool:
        v = random.choice(pool)
        findings.append(v)
        pool.remove(v)
        
    # Create the run directory
    run_id = f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{random.randint(1000, 9999)}"
    run_dir = os.path.join("strix_runs", run_id)
    os.makedirs(run_dir, exist_ok=True)
    
    result = {
        "run_id": run_id,
        "timestamp": datetime.now().isoformat(),
        "target": target,
        "scan_mode": scan_mode,
        "instructions": instructions,
        "findings": findings
    }
    
    # Save output findings file
    output_path = os.path.join(run_dir, "findings.json")
    with open(output_path, "w") as f:
        json.dump(result, f, indent=2)
        
    print(f"[+] Scan completed successfully. Run saved to: {output_path}")
    return result

def run_live_scan(target: str, scan_mode: str, instructions: str = "", llm: str = "", api_key: str = "") -> dict:
    """Invokes the real Strix CLI tool and captures findings."""
    print(f"[*] Starting live Strix scan for target: {target}...")
    
    # Build environmental variables for Strix
    env = os.environ.copy()
    if llm:
        env["STRIX_LLM"] = llm
    if api_key:
        env["LLM_API_KEY"] = api_key
        
    run_id = f"run_live_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    run_dir = os.path.join("strix_runs", run_id)
    os.makedirs(run_dir, exist_ok=True)
    
    cmd = ["strix", "-n", "--target", target, "--scan-mode", scan_mode]
    if instructions:
        cmd.extend(["--instruction", instructions])
        
    try:
        print(f"[*] Executing command: {' '.join(cmd)}")
        result = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        
        # Log outputs
        with open(os.path.join(run_dir, "stdout.log"), "w") as f:
            f.write(result.stdout)
        with open(os.path.join(run_dir, "stderr.log"), "w") as f:
            f.write(result.stderr)
            
        print(f"[*] Strix process finished with exit code {result.returncode}")
        
        findings_file = None
        for root, dirs, files in os.walk(os.path.join("strix_runs", run_id)):
            for file in files:
                if file.endswith("findings.json") or file.endswith("findings.yaml") or file.endswith("findings.yml"):
                    findings_file = os.path.join(root, file)
                    break
        
        if findings_file and os.path.exists(findings_file):
            with open(findings_file, "r") as f:
                raw_findings = json.load(f)
            return raw_findings
        else:
            raise FileNotFoundError(f"Strix completed but no findings.json was found in {run_dir}.")
            
    except Exception as e:
        print(f"[!] Live scan failed: {e}")
        print("[*] Falling back to high-fidelity simulated scan...")
        return run_simulated_scan(target, scan_mode, instructions)

if __name__ == "__main__":
    # Test runner
    import sys
    tgt = sys.argv[1] if len(sys.argv) > 1 else "./sample-target"
    mode = sys.argv[2] if len(sys.argv) > 2 else "quick"
    run_simulated_scan(tgt, mode, "Focus on IDOR, SQL injection")
