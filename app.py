import streamlit as st
import pandas as pd
import json
import os
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import db_manager
import strix_wrapper
import score_calculator

# Initialize database
db_manager.init_db()

# Page configuration
st.set_page_config(
    page_title="Strix Security Risk Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Minimalistic Black and White Theme CSS overrides
st.markdown("""
<style>
    /* Google Fonts */
    @import url('https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;700&display=swap');
    
    html, body, [class*="css"] {
        font-family: 'Space Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }
    
    .stApp {
        background-color: #ffffff;
        color: #111111;
    }
    
    /* Header - Simple clean line layout */
    .header-container {
        background: #ffffff;
        border-bottom: 2px solid #111111;
        padding: 20px 0;
        margin-bottom: 30px;
        display: flex;
        align-items: center;
        gap: 15px;
    }
    
    .header-logo {
        font-size: 36px;
    }
    
    .header-title-main {
        font-weight: 700;
        font-size: 28px;
        color: #111111;
        margin: 0;
        letter-spacing: -0.5px;
    }
    
    .header-subtitle {
        font-size: 14px;
        color: #666666;
        margin: 5px 0 0 0;
    }
    
    /* Neobrutalist / Clean B&W Cards */
    .dashboard-card {
        background: #ffffff;
        border: 2px solid #111111;
        border-radius: 0px; /* Sharp corners */
        padding: 20px;
        box-shadow: 4px 4px 0px #111111;
        transition: all 0.1s ease;
        margin-bottom: 15px;
    }
    
    .dashboard-card:hover {
        transform: translate(-2px, -2px);
        box-shadow: 6px 6px 0px #111111;
    }
    
    .card-label {
        font-size: 11px;
        color: #666666;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 1px;
    }
    
    .card-value {
        font-size: 32px;
        font-weight: 700;
        margin: 8px 0;
        color: #111111;
    }
    
    /* B&W Risk Tier Styling */
    .tier-critical { color: #ffffff; background-color: #000000; border-color: #000000; }
    .tier-high { color: #ffffff; background-color: #444444; border-color: #444444; }
    .tier-medium { color: #111111; background-color: #e0e0e0; border-color: #888888; }
    .tier-low { color: #111111; background-color: #f5f5f5; border-color: #cccccc; }
    .tier-safe { color: #666666; background-color: #ffffff; border-color: #e0e0e0; }
    
    .badge {
        padding: 4px 10px;
        border-radius: 0px;
        font-size: 11px;
        font-weight: 700;
        display: inline-block;
        border: 1px solid #111111;
        text-transform: uppercase;
    }
    
    /* Tab Overrides */
    .stTabs [data-baseweb="tab-list"] {
        gap: 5px;
        background-color: #ffffff;
        padding: 0;
        border-bottom: 2px solid #111111;
    }
    
    .stTabs [data-baseweb="tab"] {
        padding: 10px 20px;
        color: #666666;
        font-weight: 700;
        border-radius: 0px;
        border: 1px solid transparent;
        background-color: #ffffff;
        transition: all 0.1s;
    }
    
    .stTabs [data-baseweb="tab"]:hover {
        color: #111111;
        background-color: #f5f5f5;
    }
    
    .stTabs [aria-selected="true"] {
        color: #ffffff !important;
        background: #111111 !important;
        border: 1px solid #111111 !important;
    }
</style>
""", unsafe_allow_html=True)

# Custom Command Center Header
st.markdown("""
<div class="header-container">
    <div class="header-logo">🛡️</div>
    <div>
        <h1 class="header-title-main">STRIX AI RISK SCORING PLATFORM</h1>
        <p class="header-subtitle">Continuous Threat Modeling, Code Scanning & Risk Quantification with Dynamic AI Agents</p>
    </div>
</div>
""", unsafe_allow_html=True)

# Retrieve scans history from database
history = db_manager.get_history()
stats = db_manager.get_stats()

# Retrieve user-defined config weights from session state or define defaults
if 'weights' not in st.session_state:
    st.session_state.weights = score_calculator.DEFAULT_SEVERITY_WEIGHTS.copy()
if 'multipliers' not in st.session_state:
    st.session_state.multipliers = score_calculator.DEFAULT_CATEGORY_MULTIPLIERS.copy()
if 'max_possible' not in st.session_state:
    st.session_state.max_possible = score_calculator.DEFAULT_NORMALIZATION_MAX
if 'poc_multiplier' not in st.session_state:
    st.session_state.poc_multiplier = score_calculator.DEFAULT_POC_MULTIPLIER

# Main layout tabs
tab_home, tab_scan, tab_remedy, tab_reports, tab_settings = st.tabs([
    "📊 Command Dashboard", 
    "🔍 Scan Console", 
    "📋 Remediation Planner", 
    "📃 Compliance Reports", 
    "⚙️ Scoring Configuration"
])

# ----------------------------------------------------
# TAB 1: COMMAND DASHBOARD
# ----------------------------------------------------
with tab_home:
    if not history:
        st.info("No scans performed yet. Go to the 'Scan Console' tab to run your first scan!")
    else:
        # Latest scan info
        latest_scan = history[0]
        latest_report = json.loads(latest_scan["report_json"])
        
        # 1. Summary Metrics Cards (Simple B&W Cards)
        col1, col2, col3, col4 = st.columns(4)
        
        # Determine Color Badge for Tier
        tier_color_classes = {
            "Critical": "tier-critical",
            "High": "tier-high",
            "Medium": "tier-medium",
            "Low": "tier-low",
            "Safe": "tier-safe"
        }
        latest_tier = latest_scan["tier"]
        color_class = tier_color_classes.get(latest_tier, "tier-safe")
        
        with col1:
            st.markdown(f"""
            <div class="dashboard-card">
                <div class="card-label">Overall Risk Score</div>
                <div class="card-value">{latest_scan['score']}<span style="font-size: 16px; color: #666666;">/100</span></div>
                <div class="badge {color_class}">{latest_scan['tier']} RISK</div>
            </div>
            """, unsafe_allow_html=True)
            
        with col2:
            avg_tier = score_calculator.determine_risk_tier(stats['avg_score'])
            avg_color = tier_color_classes.get(avg_tier, "tier-safe")
            st.markdown(f"""
            <div class="dashboard-card">
                <div class="card-label">Average History Score</div>
                <div class="card-value">{stats['avg_score']}<span style="font-size: 16px; color: #666666;">/100</span></div>
                <div class="badge {avg_color}">HISTORICAL MEAN</div>
            </div>
            """, unsafe_allow_html=True)
            
        with col3:
            st.markdown(f"""
            <div class="dashboard-card">
                <div class="card-label">Total Vulnerabilities</div>
                <div class="card-value">{latest_scan['total_vulns']}</div>
                <div class="badge tier-high">Active Findings</div>
            </div>
            """, unsafe_allow_html=True)
            
        with col4:
            # Count PoC Confirmed rate
            findings = latest_report.get("remediation_priority", [])
            poc_count = sum(1 for f in findings if f.get("poc_confirmed", False))
            poc_rate = round((poc_count / len(findings)) * 100, 1) if findings else 0.0
            
            st.markdown(f"""
            <div class="dashboard-card">
                <div class="card-label">PoC Confirmation Rate</div>
                <div class="card-value">{poc_rate}<span style="font-size: 16px; color: #666666;">%</span></div>
                <div class="badge tier-medium">Strix Validated</div>
            </div>
            """, unsafe_allow_html=True)

        st.markdown("<br>", unsafe_allow_html=True)
        
        # 2. Charts Section (Trend + Breakdown)
        c_left, c_right = st.columns([3, 2])
        
        with c_left:
            st.subheader("📈 Security Score Trend Over Time")
            # Build history dataframe
            hist_df = pd.DataFrame(history)
            hist_df["datetime"] = pd.to_datetime(hist_df["timestamp"])
            hist_df = hist_df.sort_values(by="datetime")
            
            # Interactive Line Plotly Chart in Greyscale
            fig_trend = px.line(
                hist_df, 
                x="datetime", 
                y="score", 
                title="Risk Score Progression",
                markers=True,
                labels={"score": "Risk Score", "datetime": "Date & Time"},
                color_discrete_sequence=["#111111"]
            )
            fig_trend.update_layout(
                paper_bgcolor="rgba(255,255,255,1)",
                plot_bgcolor="rgba(255,255,255,1)",
                font_color="#111111",
                xaxis=dict(showgrid=True, gridcolor="#e0e0e0", linecolor="#111111"),
                yaxis=dict(showgrid=True, gridcolor="#e0e0e0", linecolor="#111111", range=[0, 100])
            )
            st.plotly_chart(fig_trend, use_container_width=True)
            
        with c_right:
            st.subheader("🛡️ Vulnerability Distribution")
            
            # Prepare findings for pie chart
            all_findings = []
            for scan in history:
                if scan["run_id"] == latest_scan["run_id"]:
                    all_findings = json.loads(scan["raw_findings_json"]).get("findings", [])
                    break
                    
            if all_findings:
                df_findings = pd.DataFrame(all_findings)
                
                # Pie chart for severity (Greyscale)
                fig_severity = px.pie(
                    df_findings, 
                    names="severity", 
                    title="Breakdown by Severity",
                    color="severity",
                    color_discrete_map={
                        "Critical": "#000000",
                        "High": "#444444",
                        "Medium": "#888888",
                        "Low": "#cccccc",
                        "Info": "#f0f0f0"
                    }
                )
                fig_severity.update_layout(
                    paper_bgcolor="rgba(255,255,255,1)",
                    font_color="#111111",
                    legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5)
                )
                st.plotly_chart(fig_severity, use_container_width=True)
            else:
                st.info("No vulnerability findings recorded for this scan.")

        st.markdown("<hr style='border-color: #111111;'>", unsafe_allow_html=True)
        
        # 3. Latest Scan Log table
        st.subheader("🔬 Latest Scan Finding Details")
        
        if all_findings:
            table_data = []
            for f in all_findings:
                table_data.append({
                    "Vulnerability": f.get("title"),
                    "Severity": f.get("severity"),
                    "Category Type": f.get("type"),
                    "PoC Confirmed": "✅ Confirmed" if f.get("poc_confirmed") else "❌ Unconfirmed",
                    "File Location": f.get("file"),
                    "Line No.": f.get("line")
                })
            st.dataframe(pd.DataFrame(table_data), use_container_width=True)
        else:
            st.info("No vulnerabilities found during scan.")

# ----------------------------------------------------
# TAB 2: SCAN CONSOLE
# ----------------------------------------------------
with tab_scan:
    st.subheader("🚀 Initiate Strix Agent Scanning")
    
    col_in1, col_in2 = st.columns([2, 1])
    
    with col_in1:
        target_path = st.text_input(
            "Scan Target (Local directory path, Git repository URL, or endpoint API)",
            value="https://github.com/myorg/fintech-payment-gateway",
            placeholder="e.g. /Users/dev/my-app or https://github.com/repo..."
        )
        
        col_sub1, col_sub2 = st.columns(2)
        with col_sub1:
            scan_mode = st.selectbox(
                "Select Scan Mode",
                options=["quick", "standard", "deep"],
                index=1,
                help="Quick: PR/Diff scans. Standard: Weekly checks. Deep: Complete analysis before release."
            )
        with col_sub2:
            branch_name = st.text_input("Branch Name / Ref (Optional)", value="main")
            
        custom_instructions = st.text_area(
            "Custom Agent Scanning Instructions (Optional)",
            value="Focus on IDOR, SQL injection, auth bypass",
            placeholder="Guide the AI agents. E.g., 'Focus heavily on token validation, SQL concatenation, and session handling...'"
        )
        
        # Preset shortcut buttons
        st.markdown("Quick presets:")
        p_col1, p_col2, p_col3 = st.columns(3)
        if p_col1.button("Focus on OWASP Top 10"):
            custom_instructions = "Focus on SQL injection, XSS, Broken Access Control, and Insecure Deserialization"
        if p_col2.button("Focus on Auth & Access Control"):
            custom_instructions = "Focus on IDOR, JWT validation, privilege escalation, and auth bypass"
        if p_col3.button("Focus on Info Disclosure"):
            custom_instructions = "Focus on hardcoded secrets, api keys, database configuration exposure, and verbose stack traces"
            
    with col_in2:
        st.markdown("""
        <div class="dashboard-card" style="margin-bottom: 20px;">
            <h4 style="margin-top:0; color: #111111;">🔒 Strix CLI Live Configuration</h4>
            <p style="font-size:13px; color:#666666;">For active scanning in your workspace, configure your LLM provider & API credentials.</p>
        </div>
        """, unsafe_allow_html=True)
        
        scan_type_option = st.radio(
            "Execution Mode",
            options=["Simulate High-Fidelity Scanning (No API key needed)", "Execute Live Strix CLI Scan (Requires Strix CLI)"],
            index=0
        )
        
        llm_model = st.selectbox(
            "LLM Agent Engine",
            options=["anthropic/claude-sonnet-4-6", "openai/gpt-4o", "gemini-2.5-pro"],
            index=0,
            disabled=(scan_type_option == "Simulate High-Fidelity Scanning (No API key needed)")
        )
        
        api_key = st.text_input(
            "LLM API Token",
            type="password",
            placeholder="sk-...",
            disabled=(scan_type_option == "Simulate High-Fidelity Scanning (No API key needed)")
        )
        
    st.markdown("<br>", unsafe_allow_html=True)
    
    # Run scan execution trigger
    if st.button("Start Scanning Target", use_container_width=True):
        if not target_path:
            st.error("Please enter a scan target path or URL.")
        else:
            with st.spinner("Strix AI Agents are scanning target codebase... validating with dynamic PoC verification..."):
                if "Simulate" in scan_type_option:
                    findings_data = strix_wrapper.run_simulated_scan(target_path, scan_mode, custom_instructions)
                else:
                    findings_data = strix_wrapper.run_live_scan(
                        target_path, 
                        scan_mode, 
                        custom_instructions, 
                        llm=llm_model, 
                        api_key=api_key
                    )
                    
                # Calculate scores using current active session weights
                report = score_calculator.calculate_risk(
                    findings_data,
                    weights=st.session_state.weights,
                    multipliers=st.session_state.multipliers,
                    poc_multiplier=st.session_state.poc_multiplier,
                    max_possible=st.session_state.max_possible
                )
                
                # Add metadata
                report["run_id"] = findings_data["run_id"]
                report["timestamp"] = findings_data["timestamp"]
                report["target"] = target_path
                report["scan_mode"] = scan_mode
                
                # Insert report and findings into SQL database
                db_manager.insert_scan(
                    run_id=findings_data["run_id"],
                    timestamp=findings_data["timestamp"],
                    target=target_path,
                    scan_mode=scan_mode,
                    score=report["score"],
                    tier=report["tier"],
                    total_vulns=report["total_vulns"],
                    raw_findings_json=findings_data,
                    report_json=report,
                    branch=branch_name,
                    commit_sha=f"c0ffee{datetime.now().strftime('%M%S')}"
                )
                
                st.success(f"Scan finished successfully! Generated Run ID: {findings_data['run_id']}")
                st.session_state.current_scan_run = findings_data["run_id"]
                
                # Rerun to update dashboard
                st.rerun()

# ----------------------------------------------------
# TAB 3: REMEDIATION PLANNER
# ----------------------------------------------------
with tab_remedy:
    if not history:
        st.info("Run a security scan to evaluate remediation steps.")
    else:
        # Load the latest scan report
        latest_scan = history[0]
        latest_report = json.loads(latest_scan["report_json"])
        findings = latest_report.get("remediation_priority", [])
        
        st.subheader("🎯 Prioritized Vulnerability Remediation Planner")
        st.markdown("Fixing vulnerabilities in this order will result in the **largest drop in risk score**.")
        
        if not findings:
            st.success("Clean report! No active vulnerabilities to remediate.")
        else:
            col_rem_left, col_rem_right = st.columns([3, 2])
            
            with col_rem_left:
                st.markdown("### 📋 Active Vulnerabilities & Fix Guides")
                
                # Keep track of checklist in Session State for dynamic score calculator simulator!
                fixed_items = {}
                
                for idx, v in enumerate(findings):
                    poc_indicator = " | [Proof-Of-Concept Confirmed]" if v.get("poc_confirmed") else ""
                    header_label = f"**{idx+1}. {v['title']}** ({v['severity']} | -{v['score_reduction']} pts{poc_indicator})"
                    
                    # Create card like expander
                    with st.expander(header_label, expanded=(idx==0)):
                        st.markdown(f"**Vulnerability Class**: `{v['type']}`")
                        st.markdown(f"**File Location**: `{v['file']}:{v['line']}`")
                        st.markdown(f"**Score Impact**: `+{v['score_reduction']}` points to overall score")
                        st.info(f"💡 **Remediation Steps**: {v['remediation_steps']}")
                        
                        # Fix checkbox to drive simulation
                        fixed_items[v['title']] = st.checkbox(
                            f"Mark '{v['title']}' as remediated", 
                            key=f"fix_{latest_scan['run_id']}_{idx}"
                        )
                        
            with col_rem_right:
                st.markdown("""
                <div class="dashboard-card" style="background: #fafafa;">
                    <h3 style="margin-top:0; color: #111111;">🔮 Remediation Simulator</h3>
                    <p style="font-size:14px; color:#666666;">Check off items in the fix list to simulate your team's updated risk posture before commit.</p>
                </div>
                """, unsafe_allow_html=True)
                
                # Calculate new simulated score based on checks
                simulated_total_raw = 0.0
                active_vuln_count = 0
                
                # Retrieve raw findings to recalculate score
                raw_findings = json.loads(latest_scan["raw_findings_json"]).get("findings", [])
                
                for rf in raw_findings:
                    title = rf.get("title")
                    # If this title is NOT checked as fixed, count it towards simulated score
                    if not fixed_items.get(title, False):
                        raw_score = score_calculator.calculate_vulnerability_score(
                            rf, 
                            st.session_state.weights, 
                            st.session_state.multipliers, 
                            st.session_state.poc_multiplier
                        )
                        simulated_total_raw += raw_score
                        active_vuln_count += 1
                
                # Compute simulated score
                max_pos = st.session_state.max_possible
                simulated_score = min(100.0, (simulated_total_raw / max_pos) * 100.0)
                simulated_score = round(simulated_score, 1)
                simulated_tier = score_calculator.determine_risk_tier(simulated_score)
                
                # Compare original vs simulated
                original_score = latest_scan["score"]
                score_drop = round(original_score - simulated_score, 1)
                
                # Display simulator progress metrics
                s_col1, s_col2 = st.columns(2)
                
                with s_col1:
                    st.metric(
                        label="Current Score", 
                        value=f"{original_score}/100", 
                        delta=f"{latest_scan['tier']}"
                    )
                with s_col2:
                    st.metric(
                        label="Simulated Score", 
                        value=f"{simulated_score}/100", 
                        delta=f"-{score_drop} (Fixed)" if score_drop > 0 else None,
                        delta_color="normal"
                    )
                    
                # Gauge representation of simulated risk (Greyscale)
                fig_gauge = go.Figure(go.Indicator(
                    mode = "gauge+number",
                    value = simulated_score,
                    domain = {'x': [0, 1], 'y': [0, 1]},
                    title = {'text': f"Simulated Risk Tier: {simulated_tier}", 'font': {'color': '#111111', 'size': 18}},
                    gauge = {
                        'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "#111111"},
                        'bar': {'color': "#000000"},
                        'bgcolor': "#ffffff",
                        'borderwidth': 1,
                        'bordercolor': "#111111",
                        'steps': [
                            {'range': [0, 20], 'color': '#f5f5f5'},
                            {'range': [20, 40], 'color': '#e0e0e0'},
                            {'range': [40, 60], 'color': '#cccccc'},
                            {'range': [60, 80], 'color': '#999999'},
                            {'range': [80, 100], 'color': '#555555'}
                        ]
                    }
                ))
                fig_gauge.update_layout(
                    paper_bgcolor="rgba(255,255,255,1)",
                    font={'color': '#111111'}
                )
                st.plotly_chart(fig_gauge, use_container_width=True)

# ----------------------------------------------------
# TAB 4: COMPLIANCE REPORTS
# ----------------------------------------------------
with tab_reports:
    if not history:
        st.info("Run a security scan to generate reports.")
    else:
        st.subheader("📋 Executive Security & Auditor Compliance Report")
        st.markdown("Download print-ready compliance reports including Strix validated findings.")
        
        # Select run to print
        run_options = {f"{r['timestamp']} - {r['target']} ({r['score']})": r["run_id"] for r in history}
        selected_run_label = st.selectbox("Select Scan History Run", options=list(run_options.keys()))
        selected_run_id = run_options[selected_run_label]
        
        # Fetch full details
        scan_details = db_manager.get_scan_details(selected_run_id)
        report_data = scan_details["report"]
        raw_findings = scan_details["raw_findings"].get("findings", [])
        
        # Generate HTML report content for preview and download (Strict B&W styling)
        html_report = f"""
        <html>
        <head>
            <style>
                body {{
                    font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif;
                    color: #111111;
                    padding: 30px;
                    line-height: 1.6;
                    background-color: #ffffff;
                }}
                .report-header {{
                    border-bottom: 3px solid #111111;
                    padding-bottom: 20px;
                    margin-bottom: 30px;
                }}
                .title {{
                    font-size: 28px;
                    font-weight: bold;
                    color: #111111;
                    margin: 0;
                    text-transform: uppercase;
                }}
                .meta-table {{
                    width: 100%;
                    border-collapse: collapse;
                    margin: 20px 0;
                }}
                .meta-table td, .meta-table th {{
                    border: 1px solid #111111;
                    padding: 10px;
                    text-align: left;
                }}
                .meta-table th {{
                    background-color: #f5f5f5;
                }}
                .score-badge {{
                    font-size: 24px;
                    font-weight: bold;
                    color: #ffffff;
                    background-color: #111111;
                    padding: 10px 20px;
                    border-radius: 0px;
                    display: inline-block;
                }}
                .score-badge.Critical {{ background-color: #000000; color: #ffffff; }}
                .score-badge.High {{ background-color: #444444; color: #ffffff; }}
                .score-badge.Medium {{ background-color: #888888; color: #ffffff; }}
                .score-badge.Low {{ background-color: #cccccc; color: #111111; }}
                .score-badge.Safe {{ background-color: #f5f5f5; color: #111111; border: 1px solid #111111; }}
                
                .finding-card {{
                    border: 2px solid #111111;
                    border-radius: 0px;
                    padding: 15px;
                    margin-bottom: 20px;
                    page-break-inside: avoid;
                    background-color: #ffffff;
                }}
                .finding-header {{
                    display: flex;
                    justify-content: space-between;
                    border-bottom: 1px solid #111111;
                    padding-bottom: 10px;
                    margin-bottom: 10px;
                }}
                .finding-title {{
                    font-size: 18px;
                    font-weight: bold;
                    color: #111111;
                }}
                .severity-tag {{
                    font-weight: bold;
                    text-transform: uppercase;
                    padding: 2px 8px;
                    border-radius: 0px;
                    font-size: 11px;
                    border: 1px solid #111111;
                }}
                .severity-Critical {{ background-color: #000000; color: #ffffff; }}
                .severity-High {{ background-color: #444444; color: #ffffff; }}
                .severity-Medium {{ background-color: #888888; color: #ffffff; }}
                .severity-Low {{ background-color: #cccccc; color: #111111; }}
                .severity-Info {{ background-color: #f5f5f5; color: #666666; }}
                
                .poc-box {{
                    background-color: #f9f9f9;
                    border-left: 4px solid #111111;
                    padding: 10px;
                    font-family: monospace;
                    margin: 10px 0;
                    white-space: pre-wrap;
                    border-top: 1px solid #eee;
                    border-bottom: 1px solid #eee;
                    border-right: 1px solid #eee;
                }}
            </style>
        </head>
        <body>
            <div class="report-header">
                <div style="float: right;">
                    <div class="score-badge {scan_details['tier']}">{scan_details['score']}/100 - {scan_details['tier']} Risk</div>
                </div>
                <h1 class="title">🛡️ Strix Security Compliance Audit Report</h1>
                <p style="margin: 5px 0 0 0; color: #666666;">Generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            
            <h2>1. Audit Metadata Summary</h2>
            <table class="meta-table">
                <tr>
                    <th>Scan Target</th>
                    <td>{scan_details['target']}</td>
                </tr>
                <tr>
                    <th>Scan ID</th>
                    <td><code>{scan_details['run_id']}</code></td>
                </tr>
                <tr>
                    <th>Timestamp</th>
                    <td>{scan_details['timestamp']}</td>
                </tr>
                <tr>
                    <th>Scan Mode</th>
                    <td><code>{scan_details['scan_mode']}</code></td>
                </tr>
                <tr>
                    <th>Branch / Git Ref</th>
                    <td><code>{scan_details.get('branch', 'N/A')}</code> / <code>{scan_details.get('commit_sha', 'N/A')}</code></td>
                </tr>
                <tr>
                    <th>Security Posture</th>
                    <td><strong>{scan_details['tier']} Risk</strong> (Total Findings: {scan_details['total_vulns']})</td>
                </tr>
            </table>

            <h2>2. Compliance Attestation Status</h2>
            <table class="meta-table">
                <thead>
                    <tr>
                        <th>Compliance Standard</th>
                        <th>Requirements Group</th>
                        <th>Attestation Status</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><strong>OWASP Top 10</strong></td>
                        <td>A01:2021-Broken Access Control & A03:2021-Injection</td>
                        <td>{ "⚠️ Non-compliant" if scan_details['score'] >= 40.0 else "✅ Attested - Compliant" }</td>
                    </tr>
                    <tr>
                        <td><strong>SOC 2 Type II</strong></td>
                        <td>Trust Services Criteria (Security CC6.1 - CC6.3)</td>
                        <td>{ "🔴 Critical Gaps Found" if scan_details['score'] >= 60.0 else "✅ Audit Ready - Low Risk" }</td>
                    </tr>
                    <tr>
                        <td><strong>PCI DSS 4.0</strong></td>
                        <td>Requirement 6: Develop & Maintain Secure Systems</td>
                        <td>{ "❌ Failed Gate" if scan_details['score'] >= 60.0 else "✅ Passed Gate" }</td>
                    </tr>
                </tbody>
            </table>

            <h2>3. Vulnerability Findings Details ({len(raw_findings)} total)</h2>
        """
        
        for f in raw_findings:
            poc_html = ""
            if f.get("poc_confirmed") and f.get("poc_details"):
                poc_html = f"""
                <div style="font-weight: bold; margin-top: 10px; color: #111111;">⚡ Dynamic Proof of Concept (PoC) Confirmed:</div>
                <div class="poc-box">{f.get('poc_details')}</div>
                """
            html_report += f"""
            <div class="finding-card">
                <div class="finding-header">
                    <span class="finding-title">{f.get('title')}</span>
                    <span class="severity-tag severity-{f.get('severity')}">{f.get('severity')}</span>
                </div>
                <div><strong>Vulnerability Type:</strong> <code>{f.get('type')}</code> | <strong>File Location:</strong> <code>{f.get('file')}:{f.get('line')}</code></div>
                <p style="margin: 10px 0;">{f.get('description')}</p>
                {poc_html}
                <div style="margin-top: 10px; font-weight: bold;">💡 Remediation:</div>
                <p style="margin: 5px 0 0 0; color: #555555;">{f.get('remediation')}</p>
            </div>
            """
            
        html_report += """
        </body>
        </html>
        """
        
        # Display Preview in Dashboard
        st.markdown("### 📄 Attestation Preview")
        st.components.v1.html(html_report, height=600, scrolling=True)
        
        # Download HTML Button
        st.download_button(
            label="Download Audit Report (HTML)",
            data=html_report,
            file_name=f"strix_compliance_report_{selected_run_id}.html",
            mime="text/html",
            use_container_width=True
        )

# ----------------------------------------------------
# TAB 5: SCORING CONFIGURATION
# ----------------------------------------------------
with tab_settings:
    st.subheader("⚙️ Customize Scoring Model Parameters")
    st.markdown("Customize severity weights, category multipliers, and normalization factors. The model will automatically apply updates dynamically.")
    
    col_set1, col_set2 = st.columns(2)
    
    with col_set1:
        st.markdown("#### 1. Severity Weights")
        critical_w = st.slider("Critical Severity Weight", 1.0, 20.0, float(st.session_state.weights.get("Critical", 10.0)))
        high_w = st.slider("High Severity Weight", 1.0, 15.0, float(st.session_state.weights.get("High", 7.0)))
        medium_w = st.slider("Medium Severity Weight", 1.0, 10.0, float(st.session_state.weights.get("Medium", 4.0)))
        low_w = st.slider("Low Severity Weight", 0.1, 5.0, float(st.session_state.weights.get("Low", 1.0)))
        info_w = st.slider("Info Severity Weight", 0.0, 2.0, float(st.session_state.weights.get("Info", 0.2)))
        
        st.markdown("#### 2. Normalization Scaling")
        max_possible_val = st.slider(
            "Max Possible Raw Score (Normalization Factor)", 
            10.0, 200.0, 
            float(st.session_state.max_possible),
            help="Higher values make final scores lower/safer. Lower values make scores higher/more sensitive."
        )
        
    with col_set2:
        st.markdown("#### 3. OWASP Category Multipliers")
        rce_m = st.slider("Remote Code Execution (RCE) Multiplier", 1.0, 5.0, float(st.session_state.multipliers.get("RCE", 2.0)))
        auth_m = st.slider("Auth Bypass Multiplier", 1.0, 5.0, float(st.session_state.multipliers.get("auth bypass", 1.8)))
        idor_m = st.slider("IDOR Multiplier", 1.0, 5.0, float(st.session_state.multipliers.get("IDOR", 1.5)))
        xss_m = st.slider("XSS Multiplier", 1.0, 5.0, float(st.session_state.multipliers.get("XSS", 1.2)))
        info_m = st.slider("Info Disclosure Multiplier", 0.1, 3.0, float(st.session_state.multipliers.get("info-disclosure", 0.8)))
        other_m = st.slider("Default / Other Multiplier", 0.5, 3.0, float(st.session_state.multipliers.get("default/other", 1.0)))
        
        st.markdown("#### 4. Exploitability PoC Multiplier")
        poc_m = st.slider("Strix Validated PoC Multiplier", 1.0, 3.0, float(st.session_state.poc_multiplier))
        
    if st.button("Apply & Recalculate Historical Databases", use_container_width=True):
        # Update Session State
        st.session_state.weights = {
            "Critical": critical_w,
            "High": high_w,
            "Medium": medium_w,
            "Low": low_w,
            "Info": info_w
        }
        st.session_state.multipliers = {
            "RCE": rce_m,
            "auth bypass": auth_m,
            "IDOR": idor_m,
            "XSS": xss_m,
            "info-disclosure": info_m,
            "default/other": other_m
        }
        st.session_state.max_possible = max_possible_val
        st.session_state.poc_multiplier = poc_m
        
        # Force database recalculation for all historical runs!
        conn = db_manager.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT run_id, raw_findings_json, target, scan_mode, timestamp, branch, commit_sha FROM scans")
        rows = cursor.fetchall()
        
        for row in rows:
            findings_data = json.loads(row["raw_findings_json"])
            
            # Recalculate
            new_report = score_calculator.calculate_risk(
                findings_data,
                weights=st.session_state.weights,
                multipliers=st.session_state.multipliers,
                poc_multiplier=st.session_state.poc_multiplier,
                max_possible=st.session_state.max_possible
            )
            new_report["run_id"] = row["run_id"]
            new_report["timestamp"] = row["timestamp"]
            new_report["target"] = row["target"]
            new_report["scan_mode"] = row["scan_mode"]
            
            # Write new JSON report file physically
            score_file = os.path.join("scores", f"score_report_{row['run_id']}.json")
            with open(score_file, "w") as f:
                json.dump(new_report, f, indent=2)
                
            # Update DB entry
            cursor.execute("""
                UPDATE scans SET
                    score = ?,
                    tier = ?,
                    report_json = ?
                WHERE run_id = ?
            """, (
                new_report["score"],
                new_report["tier"],
                json.dumps(new_report),
                row["run_id"]
            ))
            
        conn.commit()
        conn.close()
        
        st.success("Successfully updated scoring configuration and recalculated all scans!")
        st.rerun()
