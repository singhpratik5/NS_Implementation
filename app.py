"""
SQLi Agent - Streamlit Web UI
=============================

Web interface for the SQL Injection detection agent.
Provides real-time progress visualization and interactive controls.
"""

import streamlit as st
import time
from datetime import datetime
from pathlib import Path
import sys
import json

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

# Page configuration
st.set_page_config(
    page_title="SQLi Agent - OWASP Vulnerability Detection",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1a1a2e;
        text-align: center;
        margin-bottom: 2rem;
    }
    .sub-header {
        font-size: 1.2rem;
        color: #4a4a4a;
        text-align: center;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f8f9fa;
        border-radius: 10px;
        padding: 1rem;
        text-align: center;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    .success-text { color: #28a745; }
    .danger-text { color: #dc3545; }
    .warning-text { color: #ffc107; }
    .payload-box {
        background-color: #f5f5f5;
        border-left: 4px solid #16213e;
        padding: 0.5rem 1rem;
        margin: 0.5rem 0;
        font-family: monospace;
    }
</style>
""", unsafe_allow_html=True)


def init_session_state():
    """Initialize session state variables."""
    if "scan_running" not in st.session_state:
        st.session_state.scan_running = False
    if "scan_results" not in st.session_state:
        st.session_state.scan_results = None
    if "progress_log" not in st.session_state:
        st.session_state.progress_log = []
    if "current_payload" not in st.session_state:
        st.session_state.current_payload = 0


def render_header():
    """Render page header."""
    st.markdown('<h1 class="main-header">🔐 Agentic AI for OWASP Vulnerability Detection</h1>', unsafe_allow_html=True)
    st.markdown('<p class="sub-header">LLM-Powered Multi-Agent SQL Injection Detection Framework</p>', unsafe_allow_html=True)


def render_sidebar():
    """Render sidebar with configuration options."""
    st.sidebar.title("⚙️ Configuration")

    # Target URL - use settings default
    from sqli_agent.config import settings as app_settings
    target_url = st.sidebar.text_input(
        "Target URL",
        value=app_settings.target_url,
        help="URL of the target web application"
    )

    # LLM Provider
    provider = st.sidebar.selectbox(
        "LLM Provider",
        options=["auto", "gemini", "groq", "openrouter"],
        index=0,
        help="Select the LLM provider (auto prefers OpenRouter, then Gemini, then Groq)"
    )

    vuln_type = st.sidebar.selectbox(
        "Vulnerability Type",
        options=["sqli", "xss"],
        index=0,
        help="Select which vulnerability profile to test"
    )

    # Advanced options
    with st.sidebar.expander("Advanced Options"):
        agent_mode = st.checkbox(
            "Autonomous Agent Mode",
            value=False,
            help="Let the LLM control the entire testing flow"
        )
        generate_report = st.checkbox(
            "Generate PDF Report",
            value=True,
            help="Generate a professional PDF report after scan"
        )

    # DVWA credentials
    with st.sidebar.expander("DVWA Credentials"):
        username = st.text_input("Username", value="admin")
        password = st.text_input("Password", value="password", type="password")

    st.sidebar.markdown("---")

    # Environment status
    st.sidebar.subheader("🔑 API Status")
    try:
        from sqli_agent.config import settings
        api_keys = settings.validate_api_keys()

        if api_keys["gemini"]:
            st.sidebar.success("✓ Gemini API configured")
        else:
            st.sidebar.warning("✗ Gemini API not configured")

        if api_keys["groq"]:
            st.sidebar.success("✓ Groq API configured")
        else:
            st.sidebar.warning("✗ Groq API not configured")

        if api_keys["openrouter"]:
            st.sidebar.success("✓ OpenRouter API configured")
        else:
            st.sidebar.warning("✗ OpenRouter API not configured")

    except Exception as e:
        st.sidebar.error(f"Config error: {e}")

    return {
        "target_url": target_url,
        "provider": provider if provider != "auto" else None,
        "vuln_type": vuln_type,
        "agent_mode": agent_mode if 'agent_mode' in dir() else False,
        "generate_report": generate_report if 'generate_report' in dir() else True,
        "username": username if 'username' in dir() else "admin",
        "password": password if 'password' in dir() else "password",
    }


def render_payload_info(vuln_type: str):
    """Render payload information section."""
    st.subheader("📋 Payload Information")
    if vuln_type == "xss":
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.markdown("""
            **Reflected**
            - 5 payloads
            - Reflection and tag probes
            """)
        with col2:
            st.markdown("""
            **Attribute**
            - 5 payloads
            - Quote break-out payloads
            """)
        with col3:
            st.markdown("""
            **Event**
            - 5 payloads
            - Inline handler probes
            """)
        with col4:
            st.markdown("""
            **Script-context**
            - 5 payloads
            - JS break-out payloads
            """)
    else:
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.markdown("""
            **Boolean-based**
            - 5 payloads
            - Tests WHERE clause logic
            """)

        with col2:
            st.markdown("""
            **Time-based**
            - 5 payloads
            - Uses SLEEP() function
            """)

        with col3:
            st.markdown("""
            **Error-based**
            - 5 payloads
            - Extracts data via errors
            """)

        with col4:
            st.markdown("""
            **Union-based**
            - 5 payloads
            - Direct data extraction
            """)


def run_scan(config):
    """Run the SQLi scan."""
    from sqli_agent.agents import SQLiAgent
    from sqli_agent.reporting import PDFReportGenerator

    st.session_state.scan_running = True
    st.session_state.progress_log = []
    st.session_state.scan_results = None

    progress_placeholder = st.empty()
    log_placeholder = st.empty()
    results_placeholder = st.empty()

    def on_progress(message: str):
        st.session_state.progress_log.append(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")

    # Update target credentials in settings
    from sqli_agent.config import settings
    settings.target_url = config["target_url"]
    settings.dvwa_username = config["username"]
    settings.dvwa_password = config["password"]

    # Initialize agent
    agent = SQLiAgent(
        target_url=config["target_url"],
        llm_provider=config["provider"],
        vuln_type=config["vuln_type"],
        on_progress=on_progress
    )

    # Progress bar
    progress_bar = progress_placeholder.progress(0)

    try:
        # Run scan
        session = agent.run_with_agent() if config["agent_mode"] else agent.run()

        st.session_state.scan_results = session.to_dict()

        progress_bar.progress(100)

        # Generate report if requested
        if config["generate_report"]:
            on_progress("Generating PDF report...")
            report_gen = PDFReportGenerator()
            pdf_path = report_gen.generate(session.to_dict())
            on_progress(f"Report saved: {pdf_path}")
            st.session_state.report_path = pdf_path

    except Exception as e:
        on_progress(f"Error: {str(e)}")
        st.error(f"Scan failed: {e}")

    finally:
        st.session_state.scan_running = False

    return st.session_state.scan_results


def render_results(results):
    """Render scan results."""
    st.markdown("---")
    st.subheader("📊 Scan Results")

    if results is None:
        st.info("No results yet. Run a scan to see results.")
        return

    # Metrics row
    col1, col2, col3, col4 = st.columns(4)

    success_rate = float(results.get("success_rate", "0%").replace("%", ""))

    with col1:
        st.metric("Total Payloads", results.get("total_payloads", 0))

    with col2:
        st.metric("Successful Bypasses", results.get("successful_bypasses", 0))

    with col3:
        color = "normal" if success_rate < 40 else "inverse"
        st.metric("Success Rate", results.get("success_rate", "0%"))

    with col4:
        if success_rate >= 70:
            risk = "🔴 CRITICAL"
        elif success_rate >= 40:
            risk = "🟠 HIGH"
        elif success_rate > 0:
            risk = "🟡 MEDIUM"
        else:
            risk = "🟢 LOW"
        st.metric("Risk Level", risk)

    # Techniques breakdown
    st.subheader("📈 Results by Technique")

    technique_data = {}
    for result in results.get("results", []):
        tech = result.get("technique", "unknown")
        if tech not in technique_data:
            technique_data[tech] = {"total": 0, "success": 0}
        technique_data[tech]["total"] += 1
        if result.get("vulnerable", False):
            technique_data[tech]["success"] += 1

    cols = st.columns(4)
    for i, (tech, data) in enumerate(technique_data.items()):
        with cols[i % 4]:
            rate = (data["success"] / max(data["total"], 1)) * 100
            st.metric(
                tech.capitalize(),
                f"{data['success']}/{data['total']}",
                f"{rate:.0f}%"
            )

    # Detailed results table
    st.subheader("📝 Detailed Findings")

    vulnerable_results = [r for r in results.get("results", []) if r.get("vulnerable", False)]

    if vulnerable_results:
        for result in vulnerable_results[:10]:
            with st.expander(f"✓ {result.get('payload_id')} - {result.get('technique', '').upper()}"):
                st.markdown(f"**Payload:** `{result.get('payload', 'N/A')}`")
                st.markdown(f"**Confidence:** {result.get('confidence', 0) * 100:.0f}%")
                st.markdown(f"**Response Time:** {result.get('response_time', 0)}s")

                if result.get("indicators"):
                    st.markdown("**Indicators:**")
                    for ind in result.get("indicators", []):
                        st.markdown(f"- {ind}")

                if result.get("extracted_data"):
                    st.markdown("**Extracted Data:**")
                    for data in result.get("extracted_data", []):
                        st.code(data)
    else:
        st.info("No vulnerabilities detected.")

    # Download buttons
    st.markdown("---")
    col1, col2 = st.columns(2)

    with col1:
        if results:
            st.download_button(
                "📥 Download JSON Results",
                data=json.dumps(results, indent=2),
                file_name=f"sqli_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )

    with col2:
        if hasattr(st.session_state, "report_path") and st.session_state.report_path:
            try:
                with open(st.session_state.report_path, "rb") as f:
                    st.download_button(
                        "📄 Download PDF Report",
                        data=f.read(),
                        file_name=Path(st.session_state.report_path).name,
                        mime="application/pdf"
                    )
            except FileNotFoundError:
                st.warning("PDF report not found")


def main():
    """Main application."""
    init_session_state()
    render_header()

    # Sidebar configuration
    config = render_sidebar()

    # Main content area
    tab1, tab2, tab3 = st.tabs(["🎯 Scanner", "📚 Payloads", "📖 About"])

    with tab1:
        # Scan controls
        col1, col2, col3 = st.columns([2, 1, 1])

        with col1:
            st.info(f"Target: **{config['target_url']}** | Profile: **{config['vuln_type'].upper()}**")

        with col2:
            start_button = st.button(
                "🚀 Start Scan",
                disabled=st.session_state.scan_running,
                use_container_width=True
            )

        with col3:
            if st.button("🔄 Reset", use_container_width=True):
                st.session_state.scan_results = None
                st.session_state.progress_log = []
                st.rerun()

        # Run scan if button clicked
        if start_button:
            with st.spinner("Running SQLi scan..."):
                results = run_scan(config)
                st.rerun()

        # Progress log
        if st.session_state.progress_log:
            with st.expander("📜 Progress Log", expanded=st.session_state.scan_running):
                log_text = "\n".join(st.session_state.progress_log[-50:])
                st.code(log_text, language="")

        # Results
        render_results(st.session_state.scan_results)

    with tab2:
        render_payload_info(config["vuln_type"])

        st.markdown("---")
        st.subheader("📝 Full Payload List")

        try:
            from sqli_agent.payloads import load_payloads
            data = load_payloads(vuln_type=config["vuln_type"])

            for technique, info in data["payloads"].items():
                with st.expander(f"**{technique.upper()}** - {len(info['payloads'])} payloads"):
                    st.markdown(f"*{info['description']}*")
                    st.markdown(f"**Detection:** {info['detection_method']}")

                    for payload in info["payloads"]:
                        st.markdown(f"""
                        <div class="payload-box">
                        <strong>{payload['id']}</strong>: <code>{payload['payload']}</code>
                        </div>
                        """, unsafe_allow_html=True)
        except Exception as e:
            st.error(f"Could not load payloads: {e}")

    with tab3:
        st.markdown("""
        ## About This Project

        This is an **LLM-powered multi-agent framework** for automated SQL Injection and XSS detection,
        based on the research paper:

        > *"Leveraging LLM Agents for Autonomous Web Penetration Testing Targeting SQL Injection Vulnerability"*

        ### Features

        - 🤖 **Autonomous Agent**: Uses ReAct (Reasoning + Acting) paradigm
        - 🔄 **Multi-LLM Support**: OpenRouter, Google Gemini, and Groq
        - 📊 **Automated Reporting**: Professional PDF reports with charts
        - 🎯 **OWASP Aligned**: Targets Injection and XSS classes

        ### Architecture

        ```
        ┌─────────────────────────────────────┐
        │     Agent Orchestration Layer       │
        │     (LangChain ReAct Agent)         │
        └────────────────┬────────────────────┘
                         │
        ┌────────────────▼────────────────────┐
        │     Toolchain Integration Layer     │
        │  (HTTP Tool, Response Analyzer)     │
        └────────────────┬────────────────────┘
                         │
        ┌────────────────▼────────────────────┐
        │     Reporting & Analytics Layer     │
        │  (PDF Generator, Visualizations)    │
        └─────────────────────────────────────┘
        ```

        ### Getting Started

        1. Configure API keys in `.env` file
        2. Start DVWA target (Docker recommended)
        3. Run scan from this interface or CLI

        ### Resources

        - [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
        - [DVWA - Damn Vulnerable Web Application](https://github.com/digininja/DVWA)
        """)


if __name__ == "__main__":
    main()
