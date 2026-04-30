"""
Test Suite for SQLi Agent
=========================

Unit and integration tests for the SQL injection detection agent.
"""

import pytest
import json
from pathlib import Path
import sys

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))


class TestConfig:
    """Test configuration module."""

    def test_settings_load(self):
        """Test that settings load correctly."""
        from sqli_agent.config import Settings

        settings = Settings()
        assert settings.target_url is not None
        assert settings.max_payloads == 20

    def test_api_key_validation(self):
        """Test API key validation."""
        from sqli_agent.config import Settings

        settings = Settings()
        keys = settings.validate_api_keys()

        assert "gemini" in keys
        assert "groq" in keys
        assert "openrouter" in keys
        assert isinstance(keys["gemini"], bool)
        assert isinstance(keys["groq"], bool)
        assert isinstance(keys["openrouter"], bool)


class TestPayloads:
    """Test payload loading and structure."""

    def test_load_payloads(self):
        """Test payload JSON loading."""
        from sqli_agent.payloads import load_payloads

        data = load_payloads()
        assert "metadata" in data
        assert "payloads" in data
        assert data["metadata"]["total_payloads"] == 20

    def test_get_all_payloads(self):
        """Test getting all payloads as list."""
        from sqli_agent.payloads import get_all_payloads

        payloads = get_all_payloads()
        assert len(payloads) == 20

    def test_payload_structure(self):
        """Test individual payload structure."""
        from sqli_agent.payloads import get_all_payloads

        payloads = get_all_payloads()
        for payload in payloads:
            assert "technique" in payload
            assert "payload" in payload
            assert "id" in payload
            assert payload["technique"] in ["boolean", "time", "error", "union"]

    def test_payloads_by_technique(self):
        """Test getting payloads by technique."""
        from sqli_agent.payloads import get_payloads_by_technique

        for technique in ["boolean", "time", "error", "union"]:
            payloads = get_payloads_by_technique(technique)
            assert len(payloads) == 5
            assert all(p["technique"] == technique for p in payloads)

    def test_xss_payload_profile(self):
        """Test XSS payload profile loading."""
        from sqli_agent.payloads import load_payloads, get_all_payloads

        data = load_payloads(vuln_type="xss")
        payloads = get_all_payloads(vuln_type="xss")

        assert data["metadata"]["total_payloads"] == 20
        assert len(payloads) == 20
        assert {p["technique"] for p in payloads} == {"reflected", "attribute", "event", "script_context"}


class TestResponseAnalyzer:
    """Test response analysis functionality."""

    def test_analyzer_initialization(self):
        """Test analyzer initialization."""
        from sqli_agent.tools.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()
        assert analyzer is not None

    def test_sql_error_detection(self):
        """Test SQL error detection."""
        from sqli_agent.tools.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()

        # Test MySQL error
        content = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
        found, db_type = analyzer._check_sql_errors(content)
        assert found is True
        assert db_type == "mysql"

        # Test no error
        content = "Welcome to the application"
        found, db_type = analyzer._check_sql_errors(content)
        assert found is False

    def test_boolean_analysis(self):
        """Test boolean-based injection analysis."""
        from sqli_agent.tools.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()

        # Simulate multiple records returned
        content = "First name: admin Surname: admin First name: user Surname: user"
        result = analyzer.analyze(content, 0.5, "boolean", "' OR '1'='1")

        assert result.vulnerable is True
        assert result.confidence > 0.5

    def test_time_based_analysis(self):
        """Test time-based injection analysis."""
        from sqli_agent.tools.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()

        # 5+ second delay indicates vulnerability
        result = analyzer.analyze("", 5.5, "time", "1' AND SLEEP(5)--")
        assert result.vulnerable is True
        assert result.confidence >= 0.9

        # Fast response is not vulnerable
        result = analyzer.analyze("", 0.3, "time", "1' AND SLEEP(5)--")
        assert result.vulnerable is False

    def test_union_analysis(self):
        """Test union-based injection analysis."""
        from sqli_agent.tools.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()

        # Content with version info
        content = "First name: 10.1.48-MariaDB Surname: dvwa"
        result = analyzer.analyze(content, 0.5, "union", "1' UNION SELECT version(),database()--")

        assert result.vulnerable is True
        assert len(result.extracted_data) > 0

    def test_xss_reflection_analysis(self):
        """Test reflected XSS analysis heuristics."""
        from sqli_agent.tools.response_analyzer import ResponseAnalyzer

        analyzer = ResponseAnalyzer()
        payload = "<script>alert(1)</script>"
        content = f"<html><body>Hello {payload}</body></html>"

        result = analyzer.analyze(content, 0.2, "reflected", payload)

        assert result.vulnerable is True
        assert result.confidence >= 0.7


class TestHTTPTool:
    """Test HTTP request tool."""

    def test_session_initialization(self):
        """Test HTTP session creation."""
        from sqli_agent.tools.http_tool import HTTPSession

        session = HTTPSession("http://example.com")
        assert session.base_url == "http://example.com"
        assert session.authenticated is False


class TestReporting:
    """Test report generation."""

    def test_pdf_generator_initialization(self):
        """Test PDF generator initialization."""
        from sqli_agent.reporting.pdf_generator import PDFReportGenerator

        generator = PDFReportGenerator()
        assert generator is not None
        assert "CustomTitle" in generator.styles.byName

    def test_visualization_creation(self):
        """Test chart generation."""
        from sqli_agent.reporting.visualizations import create_technique_chart

        # Sample data
        data = {
            "results": [
                {"technique": "boolean", "vulnerable": True},
                {"technique": "boolean", "vulnerable": False},
                {"technique": "time", "vulnerable": True},
                {"technique": "error", "vulnerable": False},
                {"technique": "union", "vulnerable": True},
            ]
        }

        chart_buffer = create_technique_chart(data)
        assert chart_buffer is not None
        assert chart_buffer.getbuffer().nbytes > 0


class TestAgent:
    """Test SQLi agent functionality."""

    def test_agent_initialization(self):
        """Test agent initialization (without API keys)."""
        # This test will be skipped if no API keys are configured
        try:
            from sqli_agent.agents import SQLiAgent
            from sqli_agent.config import settings

            if any(settings.validate_api_keys().values()):
                agent = SQLiAgent()
                assert agent is not None
                assert agent.target_url is not None
            else:
                pytest.skip("No API keys configured")

        except ValueError as e:
            if "API key" in str(e):
                pytest.skip("No API keys configured")
            raise


# Run tests with: pytest tests/test_agent.py -v
if __name__ == "__main__":
    pytest.main([__file__, "-v"])
