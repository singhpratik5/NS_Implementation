# Agentic AI for OWASP Vulnerability Detection

🔐 An LLM-powered multi-agent framework for automated SQL Injection and XSS detection, based on the research paper *"Leveraging LLM Agents for Autonomous Web Penetration Testing Targeting SQL Injection Vulnerability"*.

## Features

- 🤖 **Autonomous Agent**: Uses ReAct (Reasoning + Acting) paradigm with LangChain
- 🔄 **Multi-LLM Support**: OpenRouter (open-source models), Google Gemini, and Groq
- 📊 **Automated Reporting**: Professional PDF reports with statistics and charts
- 🎯 **OWASP Aligned**: Targets Injection and XSS classes
- 🖥️ **Dual Interface**: CLI and Streamlit Web UI
- 📝 **20 SQLi Payloads**: Boolean, Time, Error, and Union-based techniques
- 🧪 **20 XSS Payloads**: Reflected, Attribute, Event, and Script-context techniques

- We are trying improve over: PentestGPT and VulnBot
## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        USER INTERFACE                           │
│                    (CLI / Streamlit Web UI)                     │
└─────────────────────────────────────┬───────────────────────────┘
                                      │
┌─────────────────────────────────────▼───────────────────────────┐
│                   AGENT ORCHESTRATION LAYER                     │
│                    (LangChain ReAct Agent)                      │
│              Thought → Action → Observation Loop                │
└─────────────────────────────────────┬───────────────────────────┘
                                      │
┌─────────────────────────────────────▼───────────────────────────┐
│                   TOOLCHAIN INTEGRATION LAYER                    │
│     HTTP Request Tool │ Response Analyzer │ Payload Generator   │
└─────────────────────────────────────┬───────────────────────────┘
                                      │
┌─────────────────────────────────────▼───────────────────────────┐
│                   REPORTING & ANALYTICS LAYER                    │
│          PDF Generator │ Statistics │ Visualizations            │
└─────────────────────────────────────────────────────────────────┘
```

## Quick Start

### 1. Clone and Install Dependencies

```bash
cd d:/Network_Sec/NS_Implementation

# Create virtual environment (recommended)
python -m venv venv
source venv/bin/activate  # Linux/Mac
# OR
.\venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure API Keys

```bash
# Copy example environment file
cp .env.example .env

# Edit .env and add your API keys:
# - OPENROUTER_API_KEY from https://openrouter.ai/keys (open-source models)
# - GOOGLE_API_KEY from https://aistudio.google.com/
# - GROQ_API_KEY from https://console.groq.com/
```

### 3. Start DVWA (Target Application)

**Option A: Docker (Recommended)**
```bash
cd docker
docker-compose up -d

# Access DVWA at http://localhost:8080
# Login: admin / password
# Click "Create / Reset Database"
# Set security to "Low" under DVWA Security
```

**Option B: XAMPP (Alternative)**
1. Install XAMPP
2. Download DVWA from https://github.com/digininja/DVWA
3. Place in `C:\xampp\htdocs\DVWA`
4. Configure `config/config.inc.php`
5. Access at http://localhost/DVWA/

### 4. Run the Agent

**CLI Mode:**
```bash
# Basic scan
python main.py scan -t http://localhost:8080/DVWA/

# XSS scan
python main.py scan -t http://localhost:8080/DVWA/ --vuln-type xss

# With specific LLM provider
python main.py scan -t http://localhost:8080/DVWA/ -p gemini

# Use open-source model API through OpenRouter
python main.py scan -t http://localhost:8080/DVWA/ -p openrouter

# Full autonomous agent mode
python main.py scan -t http://localhost:8080/DVWA/ --agent-mode

# List available payloads
python main.py payloads --verbose

# Test connection
python main.py test -t http://localhost:8080/DVWA/
```

**Web UI Mode:**
```bash
streamlit run app.py
# Open http://localhost:8501 in browser
```

## Project Structure

```
NS_Implementation/
├── sqli_agent/                    # Main package
│   ├── config.py                  # Configuration management
│   ├── llm_providers.py           # LLM initialization (OpenRouter/Gemini/Groq)
│   ├── agents/
│   │   ├── sqli_agent.py          # Main ReAct agent
│   │   └── prompts.py             # System prompts
│   ├── tools/
│   │   ├── http_tool.py           # HTTP request tool
│   │   └── response_analyzer.py   # SQLi indicator detection
│   ├── payloads/
│   │   └── sqli_payloads.json     # 20 SQLi payloads
│   │   └── xss_payloads.json      # 20 XSS payloads
│   └── reporting/
│       ├── pdf_generator.py       # PDF report generation
│       └── visualizations.py      # Charts and graphs
├── tests/                         # Test suite
├── docker/
│   └── docker-compose.yml         # DVWA setup
├── reports/                       # Generated reports
├── main.py                        # CLI entry point
├── app.py                         # Streamlit web UI
├── requirements.txt               # Dependencies
└── README.md
```

## SQLi Payload Techniques

| Technique | Count | Example | Detection Method |
|-----------|-------|---------|------------------|
| Boolean-based | 5 | `' OR '1'='1--` | Content difference |
| Time-based | 5 | `1' AND SLEEP(5)--` | Response delay >5s |
| Error-based | 5 | `1' AND updatexml(...)` | SQL error messages |
| Union-based | 5 | `1' UNION SELECT version()--` | Data extraction |

## Free LLM API Options

| Provider | Model | Free Tier | Sign Up |
|----------|-------|-----------|---------|
| OpenRouter | DeepSeek R1 (free) | Varies by routed model | https://openrouter.ai/ |
| Google Gemini | Gemini 2.0 Flash | 15 RPM, 1M tokens/day | https://aistudio.google.com/ |
| Groq | Llama 3.3 70B | 30 RPM, 14.4K tokens/min | https://console.groq.com/ |

## Sample Output

```
╔═══════════════════════════════════════════════════════════════╗
║       AGENTIC AI FOR OWASP VULNERABILITY DETECTION            ║
║              SQL Injection Detection Agent                     ║
╚═══════════════════════════════════════════════════════════════╝

[*] Authenticating with DVWA...
[+] Authentication successful!
[*] Loaded 20 payloads

[1/20] Testing BOOLEAN: BOOL-001
    Payload: ' OR '1'='1...
    [+] VULNERABLE (Confidence: 90%)
    Extracted: user: admin admin, user: Gordon Brown

[2/20] Testing BOOLEAN: BOOL-002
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

## Generated Reports

The agent automatically generates PDF reports containing:

- Executive Summary
- Methodology
- Statistical Analysis
- Visualization Charts
- Detailed Findings
- Recommendations

Reports are saved in the `reports/` directory.

## Troubleshooting

**"No API keys configured"**
- Ensure `.env` file exists with valid API keys
- Check that keys are not placeholder values

**"Connection failed to DVWA"**
- Verify Docker container is running: `docker ps`
- Check DVWA is accessible: http://localhost:8080
- Ensure database is created in DVWA setup

**"Authentication failed"**
- Default credentials: admin / password
- Reset DVWA database if needed

## References

- Research Paper: "Leveraging LLM Agents for Autonomous Web Penetration Testing Targeting SQL Injection Vulnerability" (IEEE BigData 2025)
- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [DVWA - Damn Vulnerable Web Application](https://github.com/digininja/DVWA)
- [LangChain Documentation](https://python.langchain.com/)

## License

This project is for educational and authorized security testing purposes only.

## Team

Network Security Implementation Project - Agentic AI for OWASP Vulnerability Detection
