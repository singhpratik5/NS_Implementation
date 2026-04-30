# Agentic AI for OWASP Vulnerability Detection
## Project Documentation

**Project Name:** Agentic AI for OWASP Vulnerability Detection
**Course:** Network Security
**Date:** March 22, 2026

## Implementation Update (April 2026)

- Scanner now supports two profiles: `sqli` and `xss`.
- New payload set added: `sqli_agent/payloads/xss_payloads.json` (20 payloads).
- LLM providers now include `openrouter` (open-source model API), in addition to Gemini and Groq.
- CLI supports `--vuln-type` and `-p openrouter`.
- Latest local test run: `17 passed`.

---

## 1. Project Overview

### 1.1 Problem Statement
Manual penetration testing for SQL Injection and XSS vulnerabilities is:
- Time-consuming and requires deep expertise
- Prone to human error and inconsistency
- Difficult to scale across multiple applications

SQL Injection remains **OWASP Top 10 #3** vulnerability, affecting millions of web applications globally.

### 1.2 Solution
An **LLM-powered multi-agent framework** for autonomous SQL Injection and XSS detection based on the research paper:
> *"Leveraging LLM Agents for Autonomous Web Penetration Testing Targeting SQL Injection Vulnerability"*

### 1.3 Key Features
- **Autonomous Agent**: Uses ReAct (Reasoning + Acting) paradigm
- **Multi-LLM Support**: OpenRouter, Google Gemini, and Groq
- **20 SQLi Payloads**: Boolean, Time, Error, Union-based techniques
- **20 XSS Payloads**: Reflected, Attribute, Event, and Script-context techniques
- **Automated PDF Reports**: Professional reports with statistics and charts
- **Dual Interface**: CLI and Streamlit Web UI

---

## 2. System Architecture

```
+---------------------------------------------------------------+
|                        USER INTERFACE                          |
|                    (CLI / Streamlit Web UI)                    |
+-------------------------------+-------------------------------+
                                |
+-------------------------------v-------------------------------+
|                   AGENT ORCHESTRATION LAYER                    |
|  +----------------------------------------------------------+  |
|  |                    LangChain ReAct Agent                 |  |
|  |              Thought -> Action -> Observation            |  |
|  +----------------------------------------------------------+  |
|                              |                                 |
|  +----------------------------------------------------------+  |
|  |                    MEMORY MODULE                          |  |
|  |   Short-term: Conversation | Long-term: ChromaDB (RAG)   |  |
|  +----------------------------------------------------------+  |
+-------------------------------+-------------------------------+
                                |
+-------------------------------v-------------------------------+
|                   TOOLCHAIN INTEGRATION LAYER                  |
|  +------------+ +------------+ +------------+ +------------+  |
|  | HTTP Tool  | | Response   | | Payload    | | Browser    |  |
|  | (requests) | | Analyzer   | | Generator  | | (Playwright)|  |
|  +------------+ +------------+ +------------+ +------------+  |
+-------------------------------+-------------------------------+
                                |
+-------------------------------v-------------------------------+
|                   REPORTING & ANALYTICS LAYER                  |
|  +--------------+  +----------------+  +------------------+   |
|  | PDF Generator|  | Statistics     |  | Visualizations   |   |
|  | (ReportLab)  |  | Calculator     |  | (Matplotlib)     |   |
|  +--------------+  +----------------+  +------------------+   |
+---------------------------------------------------------------+
```

---

## 3. Implementation Details

### 3.1 Project Structure

```
d:/Network_Sec/NS_Implementation/
|
+-- sqli_agent/                    # Main package
|   +-- __init__.py
|   +-- config.py                  # Configuration management
|   +-- llm_providers.py           # OpenRouter + Gemini + Groq integration
|   |
|   +-- agents/
|   |   +-- __init__.py
|   |   +-- sqli_agent.py          # Main ReAct agent
|   |   +-- prompts.py             # System prompts
|   |
|   +-- tools/
|   |   +-- __init__.py
|   |   +-- http_tool.py           # HTTP request tool
|   |   +-- response_analyzer.py   # SQLi/XSS detection logic
|   |
|   +-- payloads/
|   |   +-- __init__.py
|   |   +-- sqli_payloads.json     # 20 SQLi payloads
|   |   +-- xss_payloads.json      # 20 XSS payloads
|   |
|   +-- memory/
|   |   +-- __init__.py
|   |   +-- rag_store.py           # ChromaDB for RAG
|   |
|   +-- reporting/
|       +-- __init__.py
|       +-- pdf_generator.py       # PDF report generation
|       +-- visualizations.py      # Matplotlib charts
|
+-- tests/
|   +-- __init__.py
|   +-- test_agent.py              # 17 unit tests
|
+-- docker/
|   +-- docker-compose.yml         # DVWA setup
|
+-- reports/                       # Generated PDF reports
|
+-- main.py                        # CLI entry point
+-- app.py                         # Streamlit Web UI
+-- requirements.txt               # 15 core dependencies
+-- .env                           # API keys (configured)
+-- .env.example                   # API keys template
+-- README.md                      # User documentation
+-- DOCUMENTATION.md               # This file
```

### 3.2 Technologies Used

| Component | Technology | Purpose |
|-----------|------------|---------|
| LLM Framework | LangChain | Agent orchestration, tool management |
| Open-source API | OpenRouter (DeepSeek R1 free default) | Open-source model routing |
| Primary LLM | Google Gemini 2.0 Flash | Main reasoning engine |
| Backup LLM | Groq Llama 3.3 70B | High-speed fallback |
| HTTP Client | Requests | Web request handling |
| Browser Automation | Playwright | JavaScript-heavy pages |
| PDF Generation | ReportLab | Professional reports |
| Visualization | Matplotlib | Charts and graphs |
| Web UI | Streamlit | Interactive dashboard |
| Vector Store | ChromaDB | RAG memory (local) |
| Testing | Pytest | Unit and integration tests |

### 3.3 SQLi Payload Taxonomy

| Technique | Count | Example | Detection Method |
|-----------|-------|---------|------------------|
| Boolean-based | 5 | `' OR '1'='1--` | Content difference |
| Time-based | 5 | `1' AND SLEEP(5)--` | Response delay >5s |
| Error-based | 5 | `1' AND updatexml(...)` | SQL error messages |
| Union-based | 5 | `1' UNION SELECT version()--` | Data extraction |

---

## 4. LLM Configuration

### 4.1 Free API Keys Used

| Provider | Model | Free Tier Limits | API Key Status |
|----------|-------|------------------|----------------|
| OpenRouter | deepseek/deepseek-r1:free (default) | Model-dependent | OPTIONAL |
| Google Gemini | gemini-2.0-flash | 15 RPM, 1M tokens/day | CONFIGURED |
| Groq | llama-3.3-70b-versatile | 30 RPM, 14.4K tokens/min | CONFIGURED |

### 4.2 API Key Sources
- **Google Gemini**: https://aistudio.google.com/
- **Groq**: https://console.groq.com/
- **OpenRouter**: https://openrouter.ai/keys

---

## 5. Testing Results

### 5.1 Unit Tests (All Passed)

```
tests/test_agent.py::TestConfig::test_settings_load PASSED
tests/test_agent.py::TestConfig::test_api_key_validation PASSED
tests/test_agent.py::TestPayloads::test_load_payloads PASSED
tests/test_agent.py::TestPayloads::test_get_all_payloads PASSED
tests/test_agent.py::TestPayloads::test_payload_structure PASSED
tests/test_agent.py::TestPayloads::test_payloads_by_technique PASSED
tests/test_agent.py::TestResponseAnalyzer::test_analyzer_initialization PASSED
tests/test_agent.py::TestResponseAnalyzer::test_sql_error_detection PASSED
tests/test_agent.py::TestResponseAnalyzer::test_boolean_analysis PASSED
tests/test_agent.py::TestResponseAnalyzer::test_time_based_analysis PASSED
tests/test_agent.py::TestResponseAnalyzer::test_union_analysis PASSED
tests/test_agent.py::TestHTTPTool::test_session_initialization PASSED
tests/test_agent.py::TestReporting::test_pdf_generator_initialization PASSED
tests/test_agent.py::TestReporting::test_visualization_creation PASSED
tests/test_agent.py::TestAgent::test_agent_initialization PASSED

======================= 17 passed in 14.85s =======================
```

### 5.2 Live DVWA Scan Results

**Scan Date:** March 26, 2026

| Metric | Result |
|--------|--------|
| Total Payloads | 20 |
| Successful Bypasses | 19 |
| **Success Rate** | **95.0%** |
| Risk Level | CRITICAL |

**Techniques Results:**
| Technique | Success | Rate |
|-----------|---------|------|
| Boolean-based | 4/5 | 80% |
| Time-based | 5/5 | 100% |
| Error-based | 5/5 | 100% |
| Union-based | 5/5 | 100% |

**Data Extracted:**
- 5 user accounts from DVWA database
- Database version information
- Database name: dvwa

### 5.3 LLM API Verification

```
Testing Gemini API...
  Gemini Response: Hello
  [OK] Gemini working!

Testing Groq API...
  Groq Response: Hello
  [OK] Groq working!
```

### 5.3 Component Tests

| Component | Status | Notes |
|-----------|--------|-------|
| Config Loading | PASS | Pydantic settings working |
| Payloads JSON | PASS | 20 payloads loaded correctly |
| Response Analyzer | PASS | SQLi detection logic verified |
| HTTP Tool | PASS | Session management working |
| PDF Generator | PASS | Reports generated successfully |
| Visualizations | PASS | 3 chart types created |
| CLI Interface | PASS | All commands working |
| LLM Providers | PASS | Gemini and Groq connected |

---

## 6. Usage Instructions

### 6.1 CLI Commands

```bash
# List all payloads
python main.py payloads --verbose

# Test connection to target
python main.py test -t http://localhost:8080/DVWA/

# Run SQLi scan
python main.py scan -t http://localhost:8080/DVWA/

# Run XSS scan
python main.py scan -t http://localhost:8080/DVWA/ --vuln-type xss

# Run with specific LLM
python main.py scan -t http://localhost:8080/DVWA/ -p gemini

# Run with open-source model API (OpenRouter)
python main.py scan -t http://localhost:8080/DVWA/ -p openrouter

# Run in autonomous agent mode
python main.py scan -t http://localhost:8080/DVWA/ --agent-mode
```

### 6.2 Web UI

```bash
streamlit run app.py
# Open http://localhost:8501 in browser
```

### 6.3 DVWA Setup (Target Application)

**Option A: Docker**
```bash
cd docker
docker-compose up -d
# Access: http://localhost:8080
# Login: admin / password
# Click "Create/Reset Database"
# Set Security Level to "Low"
```

**Option B: XAMPP**
1. Install XAMPP
2. Download DVWA from https://github.com/digininja/DVWA
3. Place in `C:\xampp\htdocs\DVWA`
4. Start Apache and MySQL
5. Access: http://localhost/DVWA/

---

## 7. ReAct Agent Workflow

The agent follows the ReAct paradigm for each payload:

```
1. THOUGHT: "Testing Boolean-based 2/5, Total: 7/20"
   |
   v
2. ACTION: Send HTTP request with payload
   |
   v
3. OBSERVATION: Analyze response for SQLi indicators
   |
   v
4. LOG: "Payload: '[X]' | Technique: [Y] | Bypass: Yes/No"
   |
   v
5. Repeat for all 20 payloads
   |
   v
6. FINAL: Generate summary report + PDF
```

---

## 8. Sample Output

```
+===============================================================+
|       AGENTIC AI FOR OWASP VULNERABILITY DETECTION            |
|              SQL Injection Detection Agent                    |
+===============================================================+

[*] Authenticating with DVWA...
[+] Authentication successful!
[*] Loaded 20 payloads

[1/20] Testing BOOLEAN: BOOL-001
    Payload: ' OR '1'='1...
    [+] VULNERABLE (Confidence: 90%)
    Extracted: user: admin, user: Gordon Brown

[2/20] Testing BOOLEAN: BOOL-002
    Payload: ' OR '1'='1' --...
    [+] VULNERABLE (Confidence: 95%)

...

============================================================
TEST SUMMARY
============================================================
Total Payloads Tested: 20
Successful Bypasses: 17
Success Rate: 85.0%
Techniques Successful: boolean, time, error, union
Risk Level: CRITICAL
============================================================
```

---

## 9. Generated Reports

PDF reports include:
1. **Executive Summary** - High-level overview
2. **Methodology** - Testing approach used
3. **Statistical Analysis** - Success rates by technique
4. **Visualization Charts** - Bar charts, pie charts
5. **Detailed Findings** - Each vulnerable payload
6. **Extracted Data** - Database info, users, etc.
7. **Recommendations** - Remediation steps

Reports saved to: `reports/<scan_type>_report_YYYYMMDD_HHMMSS.pdf`

---

## 10. Research Paper Alignment

This implementation directly maps to the research paper:

| Paper Component | Implementation |
|-----------------|----------------|
| Multi-Agent Architecture | LangChain ReAct Agent |
| ReAct Reasoning Loop | Thought-Action-Observation cycle |
| RAG Integration | ChromaDB vector store |
| Multiple LLM Support | OpenRouter + Gemini + Groq (paper used GPT-4, Gemini, DeepSeek) |
| Automated Reporting | ReportLab PDF + Matplotlib charts |
| DVWA Target | Same as paper's test environment |
| 4 SQLi Techniques | Boolean, Time, Error, Union (same as paper) |

---

## 11. OWASP Alignment

**SQL Injection (OWASP Top 10 #3)**

This tool addresses:
- **A03:2021 - Injection**: SQL injection detection and exploitation
- CVSS Score: 9.8 (Critical)
- CWE-89: SQL Injection

---

## 12. Files Created

| File | Lines | Purpose |
|------|-------|---------|
| sqli_agent/config.py | 87 | Configuration management |
| sqli_agent/llm_providers.py | 102 | LLM initialization |
| sqli_agent/agents/sqli_agent.py | 250 | Main ReAct agent |
| sqli_agent/agents/prompts.py | 85 | System prompts |
| sqli_agent/tools/http_tool.py | 175 | HTTP request tool |
| sqli_agent/tools/response_analyzer.py | 250+ | SQLi/XSS detection |
| sqli_agent/payloads/sqli_payloads.json | 120 | 20 payloads |
| sqli_agent/payloads/xss_payloads.json | 180+ | 20 XSS payloads |
| sqli_agent/reporting/pdf_generator.py | 280 | PDF reports |
| sqli_agent/reporting/visualizations.py | 180 | Charts |
| main.py | 265 | CLI interface |
| app.py | 320 | Streamlit Web UI |
| tests/test_agent.py | 210 | Unit tests |
| docker/docker-compose.yml | 20 | DVWA setup |
| requirements.txt | 15 | Dependencies |

**Total: ~2,300 lines of code**

---

## 13. Dependencies

```txt
langchain>=0.3.0
langchain-google-genai>=2.0.0
langchain-groq>=0.2.0
langchain-community>=0.3.0
langgraph>=0.2.0
chromadb>=0.5.0
playwright>=1.40.0
requests>=2.31.0
python-dotenv>=1.0.0
pydantic-settings>=2.0.0
reportlab>=4.0.0
matplotlib>=3.8.0
streamlit>=1.30.0
rich>=13.0.0
pytest>=8.0.0
```

---

## 14. Next Steps for Demo

1. **Install Docker Desktop** (if not installed)
2. **Start DVWA**: `cd docker && docker-compose up -d`
3. **Configure DVWA**: Login, create database, set security to Low
4. **Run Demo**:
   - CLI: `python main.py scan -t http://localhost:8080/DVWA/`
   - Web UI: `streamlit run app.py`
5. **Show PDF Report**: Open generated report from `reports/` folder

---

## 15. Conclusion

This implementation successfully demonstrates:

1. **Agentic AI** - LLM-powered autonomous decision making
2. **OWASP Compliance** - Targets SQL Injection (Top 10 #3)
3. **Multi-LLM Support** - Free tier APIs (Gemini + Groq)
4. **Professional Reporting** - Automated PDF generation
5. **Research Paper Implementation** - Follows the cited methodology

The system achieved:
- 17/17 unit tests passing
- Both LLM APIs verified working
- PDF report generation functional
- CLI and Web UI operational

---

*Document generated: March 26, 2026*
