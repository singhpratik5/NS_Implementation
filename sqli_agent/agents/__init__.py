"""SQLi Agent - Agents subpackage."""

from sqli_agent.agents.sqli_agent import SQLiAgent
from sqli_agent.agents.prompts import SQLI_SYSTEM_PROMPT, XSS_SYSTEM_PROMPT

__all__ = ["SQLiAgent", "SQLI_SYSTEM_PROMPT", "XSS_SYSTEM_PROMPT"]
