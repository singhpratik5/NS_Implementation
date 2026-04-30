"""
Agentic AI for OWASP Vulnerability Detection
=============================================

An LLM-powered multi-agent framework for automated SQLi and XSS detection.
Based on the research paper: "Leveraging LLM Agents for Autonomous Web
Penetration Testing Targeting SQL Injection Vulnerability"

Features:
- ReAct reasoning loop for autonomous testing
- Multiple LLM support (OpenRouter, Gemini, Groq)
- Automated PDF report generation
- 20 SQLi and 20 XSS payloads across 4 techniques each
"""

__version__ = "1.0.0"
__author__ = "Network Security Team"

from sqli_agent.config import settings
