# SQLi + XSS Agent - Demo 
##(XAMPP)
---
## SETUP 

### Step 1: Start XAMPP Services
1. Open **XAMPP Control Panel** (run as Administrator)
2. Click **Start** next to **Apache**
3. Click **Start** next to **MySQL**

### Step 2: Setup DVWA Database
1. Open browser: http://localhost/DVWA/setup.php
2. Scroll down and click **"Create / Reset Database"**
3. You should see "Setup successful!"

### Step 3: Login to DVWA
1. Go to: http://localhost/DVWA/login.php
2. Login: `admin` / `password`
3. Go to **DVWA Security** (left menu)
4. Verify Security Level is **"Low"** (already set)

### Step 4: Verify Setup
```bash
cd d:/Network_Sec/NS_Implementation
python main.py test -t http://localhost/DVWA/
```
Should show: `[OK] DVWA detected!`

---

## DEMO FLOW 

### Part 1: Introduction (1 min)
- Show `DOCUMENTATION.md` - explain architecture diagram
- Mention: "LLM-powered autonomous SQLi + XSS detection"
- Show research paper connection

### Part 2: Show Payloads (1 min)
```bash
python main.py payloads --vuln-type sqli --verbose
python main.py payloads --vuln-type xss --verbose
```
Explain the 4 techniques: Boolean, Time, Error, Union

### Part 3: Run CLI Scan (3-4 min)
```bash
python main.py scan -t http://localhost/DVWA/
python main.py scan -t http://localhost/DVWA/ --vuln-type xss
```
During scan, explain:
- ReAct loop: Thought -> Action -> Observation
- Each payload being tested
- Vulnerability detection indicators

### Part 4: PDF Report 
Open the generated PDF from `reports/` folder
- Show executive summary
- Show charts and statistics
- Highlight findings

### Part 5: Web UI Demo 
```bash
streamlit run app.py
```
Open http://localhost:8501
- Show real-time progress
- Download JSON/PDF results

---

## KEY TALKING POINTS

1. **Why Agentic AI?**
   - Autonomous decision making
   - No manual payload crafting needed
   - Consistent and thorough testing

2. **OWASP Alignment**
   - SQL Injection (A03) and XSS (A03/A07 contexts) are high impact risks
   - Critical vulnerability (CVSS 9.8)

3. **Free LLMs Used**
   - OpenRouter (open-source model API)
   - Google Gemini
   - Groq Llama 3.3
   - No cost for testing

4. **Research Paper**
   - Based on IEEE BigData 2025 paper
   - ReAct paradigm implementation
   - 85% success rate in paper

---

## TROUBLESHOOTING

| Issue | Solution |
|-------|----------|
| DVWA not loading | Check Apache is running in XAMPP |
| Database error | Go to setup.php and recreate database |
| Authentication failed | Default creds: admin/password |
| API error | Verify .env file has valid keys |
| No vulnerabilities found | Ensure DVWA security is "Low" |
| Port 80 in use | Stop other web servers (IIS, etc.) |

---

## QUICK COMMANDS CHEAT SHEET

```bash
# Navigate to project
cd d:/Network_Sec/NS_Implementation

# Run scan
python main.py scan -t http://localhost/DVWA/
python main.py scan -t http://localhost/DVWA/ --vuln-type xss

# Run Web UI
streamlit run app.py

# Run tests
python -m pytest tests/ -v

# List payloads
python main.py payloads --vuln-type sqli --verbose
python main.py payloads --vuln-type xss --verbose

# Test connection
python main.py test -t http://localhost/DVWA/
```

---

## DVWA URLs

| Page | URL |
|------|-----|
| Login | http://localhost/DVWA/login.php |
| Setup | http://localhost/DVWA/setup.php |
| SQLi Page | http://localhost/DVWA/vulnerabilities/sqli/ |
| XSS Reflected Page | http://localhost/DVWA/vulnerabilities/xss_r/ |
| Security | http://localhost/DVWA/security.php |

---

## SUCCESS CRITERIA

After demo, you should have demonstrated:
- [x] Autonomous SQLi/XSS detection
- [x] Multiple payload techniques
- [x] LLM reasoning (ReAct)
- [x] Automated report generation
- [x] OWASP vulnerability detection

---

*Keep this file open during demo for quick reference!*
