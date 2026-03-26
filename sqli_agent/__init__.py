"""
Agentic AI for OWASP Vulnerability Detection
=============================================

An LLM-powered multi-agent framework for automated SQL Injection detection.
Based on the research paper: "Leveraging LLM Agents for Autonomous Web
Penetration Testing Targeting SQL Injection Vulnerability"

Features:
- ReAct reasoning loop for autonomous testing
- Multiple LLM support (Gemini, Groq)
- Automated PDF report generation
- 20 SQLi payloads across 4 techniques
"""

__version__ = "1.0.0"
__author__ = "Network Security Team"

from sqli_agent.config import settings
