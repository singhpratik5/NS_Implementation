"""
Response Analyzer
=================

Analyzes HTTP responses for SQL injection indicators.
Detects successful injections based on content, errors, and timing.
"""

import re
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, field
from langchain_core.tools import tool
from pydantic import BaseModel, Field


@dataclass
class AnalysisResult:
    """Result of response analysis."""
    vulnerable: bool
    confidence: float  # 0.0 to 1.0
    technique: str
    indicators: List[str] = field(default_factory=list)
    extracted_data: List[str] = field(default_factory=list)
    details: str = ""


class ResponseAnalyzer:
    """Analyzes HTTP responses for SQLi indicators."""

    # SQL error patterns by database
    SQL_ERRORS = {
        "mysql": [
            r"SQL syntax.*MySQL",
            r"Warning.*mysql_",
            r"MySQLSyntaxErrorException",
            r"valid MySQL result",
            r"check the manual that corresponds to your MySQL",
            r"MySql.*Error",
            r"SQL syntax.*MariaDB",
        ],
        "postgresql": [
            r"PostgreSQL.*ERROR",
            r"Warning.*\Wpg_",
            r"valid PostgreSQL result",
            r"Npgsql\.",
            r"PG::SyntaxError",
        ],
        "mssql": [
            r"Driver.*SQL[\-\_\ ]*Server",
            r"OLE DB.*SQL Server",
            r"SQLServer JDBC Driver",
            r"SqlException",
            r"Unclosed quotation mark",
        ],
        "oracle": [
            r"ORA-\d{5}",
            r"Oracle error",
            r"Oracle.*Driver",
            r"Warning.*oci_",
        ],
        "sqlite": [
            r"SQLite/JDBCDriver",
            r"SQLite\.Exception",
            r"System\.Data\.SQLite\.SQLiteException",
            r"sqlite3\.OperationalError",
        ],
        "generic": [
            r"SQL syntax",
            r"SQL error",
            r"syntax error",
            r"unexpected end of SQL",
            r"quoted string not properly terminated",
            r"unclosed quotation",
        ]
    }

    # Patterns indicating successful data extraction
    DATA_PATTERNS = {
        "version": [
            r"(\d+\.\d+\.\d+[-\w]*)",  # Version numbers
            r"(MariaDB|MySQL|PostgreSQL|Oracle|MSSQL|SQLite)[\s\-]+[\d\.]+",
        ],
        "database": [
            r"database\(\)[:\s]+(\w+)",
            r"current_database[:\s]+(\w+)",
        ],
        "user": [
            r"user\(\)[:\s]+(\w+@\w+)",
            r"current_user[:\s]+(\w+)",
        ],
        "tables": [
            r"table_name[:\s]+(\w+)",
            r"Tables_in_\w+[:\s]+(\w+)",
        ],
        "credentials": [
            r"password[:\s]+([a-f0-9]{32})",  # MD5 hash
            r"password[:\s]+(\$\w+\$[^\s]+)",  # bcrypt/other hashes
        ]
    }

    # DVWA specific patterns
    DVWA_PATTERNS = {
        "user_data": [
            r"First name:\s*(\w+)",
            r"Surname:\s*(\w+)",
            r"ID:\s*(\d+)",
        ],
        "all_users": r"First name:.*Surname:",
    }

    # XSS indicators (reflection + dangerous sinks)
    XSS_PATTERNS = {
        "dangerous_tags": [
            r"<script[^>]*>",
            r"<img[^>]+onerror\s*=",
            r"<svg[^>]+onload\s*=",
            r"<body[^>]+onload\s*=",
            r"</script><script",
        ],
        "dangerous_attributes": [
            r"on\w+\s*=\s*['\"]?[^'\">]+",
            r"javascript:\s*alert\s*\(",
            r"data:text/html",
        ],
        "script_context_breakouts": [
            r"['\"]\s*;\s*alert\s*\(",
            r"</script>\s*<script",
            r"\$\{\s*alert\s*\(",
        ],
    }

    def __init__(self):
        self.baseline_content = None
        self.baseline_length = 0

    def set_baseline(self, content: str):
        """Set baseline response for comparison."""
        self.baseline_content = content
        self.baseline_length = len(content)

    def analyze(
        self,
        response_content: str,
        response_time: float,
        technique: str,
        payload: str
    ) -> AnalysisResult:
        """Analyze response for SQLi indicators."""

        indicators = []
        extracted_data = []
        confidence = 0.0

        # Check for SQL errors (indicates vulnerability)
        error_found, error_type = self._check_sql_errors(response_content)
        if error_found:
            indicators.append(f"SQL error detected ({error_type})")
            confidence = max(confidence, 0.8)

        # Check based on technique
        if technique == "boolean":
            result = self._analyze_boolean(response_content, payload)
            indicators.extend(result["indicators"])
            confidence = max(confidence, result["confidence"])

        elif technique == "time":
            result = self._analyze_time(response_time)
            indicators.extend(result["indicators"])
            confidence = max(confidence, result["confidence"])

        elif technique == "error":
            result = self._analyze_error(response_content)
            indicators.extend(result["indicators"])
            extracted_data.extend(result["extracted"])
            confidence = max(confidence, result["confidence"])

        elif technique == "union":
            result = self._analyze_union(response_content)
            indicators.extend(result["indicators"])
            extracted_data.extend(result["extracted"])
            confidence = max(confidence, result["confidence"])

        elif technique in {"reflected", "attribute", "event", "script_context"}:
            result = self._analyze_xss(response_content, payload, technique)
            indicators.extend(result["indicators"])
            extracted_data.extend(result["extracted"])
            confidence = max(confidence, result["confidence"])

        # DVWA-specific checks
        dvwa_result = self._check_dvwa_specific(response_content)
        if dvwa_result["found"]:
            indicators.extend(dvwa_result["indicators"])
            extracted_data.extend(dvwa_result["extracted"])
            confidence = max(confidence, 0.9)

        vulnerable = confidence >= 0.5

        return AnalysisResult(
            vulnerable=vulnerable,
            confidence=round(confidence, 2),
            technique=technique,
            indicators=indicators,
            extracted_data=extracted_data,
            details=self._generate_details(indicators, extracted_data, confidence)
        )

    def _check_sql_errors(self, content: str) -> Tuple[bool, str]:
        """Check for SQL error messages in response."""
        for db_type, patterns in self.SQL_ERRORS.items():
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return True, db_type
        return False, ""

    def _analyze_boolean(self, content: str, payload: str) -> Dict:
        """Analyze boolean-based injection response."""
        indicators = []
        confidence = 0.0

        # Compare with baseline if available
        if self.baseline_content:
            length_diff = abs(len(content) - self.baseline_length)
            if length_diff > 100:
                indicators.append(f"Content length changed ({length_diff} bytes)")
                confidence = 0.7

        # Check for "always true" payload effects
        if "OR '1'='1" in payload or "OR 1=1" in payload:
            # Look for multiple results or "all users" pattern
            if content.count("First name:") > 1 or content.count("<tr>") > 2:
                indicators.append("Multiple records returned (bypass successful)")
                confidence = 0.9

        return {"indicators": indicators, "confidence": confidence}

    def _analyze_time(self, response_time: float) -> Dict:
        """Analyze time-based injection response."""
        indicators = []
        confidence = 0.0

        if response_time >= 5.0:
            indicators.append(f"Response delayed {response_time:.1f}s (SLEEP successful)")
            confidence = 0.95
        elif response_time >= 3.0:
            indicators.append(f"Response delayed {response_time:.1f}s (possible time-based)")
            confidence = 0.6

        return {"indicators": indicators, "confidence": confidence}

    def _analyze_error(self, content: str) -> Dict:
        """Analyze error-based injection response."""
        indicators = []
        extracted = []
        confidence = 0.0

        # Look for extracted data in error messages
        for data_type, patterns in self.DATA_PATTERNS.items():
            for pattern in patterns:
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    for match in matches:
                        extracted.append(f"{data_type}: {match}")
                    indicators.append(f"Extracted {data_type} via error message")
                    confidence = 0.9

        return {"indicators": indicators, "extracted": extracted, "confidence": confidence}

    def _analyze_union(self, content: str) -> Dict:
        """Analyze union-based injection response."""
        indicators = []
        extracted = []
        confidence = 0.0

        # Check for version information
        version_match = re.search(r"(\d+\.\d+\.\d+[-\w]*MariaDB|\d+\.\d+\.\d+)", content)
        if version_match:
            extracted.append(f"version: {version_match.group(1)}")
            indicators.append("Database version extracted")
            confidence = 0.95

        # Check for database name
        if "dvwa" in content.lower() and "database()" not in content.lower():
            extracted.append("database: dvwa")
            indicators.append("Database name extracted")
            confidence = max(confidence, 0.9)

        # Check for table names
        tables = ["users", "guestbook", "information_schema"]
        for table in tables:
            if table in content.lower():
                extracted.append(f"table: {table}")
                indicators.append(f"Table '{table}' discovered")
                confidence = max(confidence, 0.85)

        # Check for user/password data
        if re.search(r"(admin|user|root).*([a-f0-9]{32}|password)", content, re.IGNORECASE):
            indicators.append("Potential credentials extracted")
            confidence = 0.95

        return {"indicators": indicators, "extracted": extracted, "confidence": confidence}

    def _check_dvwa_specific(self, content: str) -> Dict:
        """Check DVWA-specific response patterns."""
        indicators = []
        extracted = []
        found = False

        # Check for user data display
        names = re.findall(r"First name:\s*(\w+)", content)
        surnames = re.findall(r"Surname:\s*(\w+)", content)

        if names and surnames:
            found = True
            for name, surname in zip(names, surnames):
                extracted.append(f"user: {name} {surname}")
            indicators.append(f"Extracted {len(names)} user record(s) from DVWA")

        return {"found": found, "indicators": indicators, "extracted": extracted}

    def _analyze_xss(self, content: str, payload: str, technique: str) -> Dict:
        """Analyze response for reflected XSS indicators."""
        indicators = []
        extracted = []
        confidence = 0.0

        # Reflection check: if raw payload appears unescaped, risk is high.
        if payload and payload in content:
            indicators.append("Payload reflected without output encoding")
            extracted.append(f"reflected_payload: {payload[:80]}")
            confidence = max(confidence, 0.75)

        # Common HTML escaping patterns suggest filtering happened.
        escaped_payload = (
            payload.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;")
        )
        if escaped_payload in content and confidence < 0.7:
            indicators.append("Payload appears HTML-escaped (partial mitigation)")
            confidence = max(confidence, 0.2)

        for label, patterns in self.XSS_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    indicators.append(f"Detected XSS sink pattern: {label}")
                    confidence = max(confidence, 0.85)
                    break

        if technique == "script_context" and re.search(r"<script", content, re.IGNORECASE):
            indicators.append("Script block context present for breakout payload")
            confidence = max(confidence, 0.7)

        return {"indicators": indicators, "extracted": extracted, "confidence": confidence}

    def _generate_details(
        self,
        indicators: List[str],
        extracted: List[str],
        confidence: float
    ) -> str:
        """Generate human-readable analysis details."""
        parts = []

        if indicators:
            parts.append("Indicators:\n" + "\n".join(f"  - {i}" for i in indicators))

        if extracted:
            parts.append("Extracted Data:\n" + "\n".join(f"  - {e}" for e in extracted))

        parts.append(f"Confidence: {confidence * 100:.0f}%")

        return "\n".join(parts)


# Tool wrapper for LangChain
class AnalyzeResponseInput(BaseModel):
    """Input schema for response analysis tool."""
    response_content: str = Field(description="HTTP response body content")
    response_time: float = Field(description="Response time in seconds")
    technique: str = Field(description="Technique name (SQLi or XSS modes)")
    payload: str = Field(description="The SQLi payload that was used")


@tool("analyze_response", args_schema=AnalyzeResponseInput)
def analyze_response_tool(
    response_content: str,
    response_time: float,
    technique: str,
    payload: str
) -> str:
    """
    Analyze an HTTP response for injection indicators.

    Use this tool after making an HTTP request with a test payload
    to determine if the injection was successful.

    Args:
        response_content: The HTTP response body
        response_time: How long the request took (seconds)
        technique: Type of SQLi (boolean, time, error, union)
        payload: The payload that was sent

    Returns:
        Analysis result with vulnerability status and extracted data.
    """
    analyzer = ResponseAnalyzer()
    result = analyzer.analyze(response_content, response_time, technique, payload)

    return f"""
SQLi Analysis Result:
- Vulnerable: {'YES' if result.vulnerable else 'NO'}
- Confidence: {result.confidence * 100:.0f}%
- Technique: {result.technique}

{result.details}

Payload tested: {payload}
"""
