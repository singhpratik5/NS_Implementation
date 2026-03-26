"""
HTTP Request Tool
=================

LangChain tool for making HTTP requests with SQLi payloads.
Handles authentication, session management, and response capture.
"""

import time
import requests
from typing import Optional, Dict, Any
from urllib.parse import urljoin, urlparse
from langchain_core.tools import tool
from pydantic import BaseModel, Field

from sqli_agent.config import settings


class HTTPSession:
    """Manages HTTP session with DVWA authentication."""

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.authenticated = False
        self.csrf_token = None

    def login(self, username: str = None, password: str = None) -> bool:
        """Login to DVWA and establish session."""
        username = username or settings.dvwa_username
        password = password or settings.dvwa_password

        try:
            # Get login page for CSRF token
            login_url = f"{self.base_url}/login.php"
            resp = self.session.get(login_url, timeout=10)

            # Extract CSRF token
            if "user_token" in resp.text:
                import re
                match = re.search(r"name=['\"]user_token['\"].*?value=['\"]([^'\"]+)['\"]", resp.text)
                if match:
                    self.csrf_token = match.group(1)

            # Perform login
            login_data = {
                "username": username,
                "password": password,
                "Login": "Login",
            }
            if self.csrf_token:
                login_data["user_token"] = self.csrf_token

            resp = self.session.post(login_url, data=login_data, timeout=10)

            # Check if login successful
            if "Welcome" in resp.text or "index.php" in resp.url:
                self.authenticated = True
                # Set security level to low
                self._set_security_low()
                return True

            return False

        except Exception as e:
            print(f"Login failed: {e}")
            return False

    def _set_security_low(self):
        """Set DVWA security level to low."""
        try:
            security_url = f"{self.base_url}/security.php"
            resp = self.session.get(security_url, timeout=10)

            # Extract new CSRF token
            import re
            match = re.search(r"name=['\"]user_token['\"].*?value=['\"]([^'\"]+)['\"]", resp.text)
            if match:
                csrf_token = match.group(1)

                # Set to low security
                data = {
                    "security": "low",
                    "seclev_submit": "Submit",
                    "user_token": csrf_token
                }
                self.session.post(security_url, data=data, timeout=10)
        except Exception:
            pass  # Security setting is optional

    def request(
        self,
        method: str,
        path: str,
        params: Dict = None,
        data: Dict = None,
        timeout: int = None
    ) -> Dict[str, Any]:
        """Make HTTP request and capture response details."""
        timeout = timeout or settings.payload_timeout
        url = urljoin(self.base_url + "/", path.lstrip("/"))

        start_time = time.time()

        try:
            resp = self.session.request(
                method=method.upper(),
                url=url,
                params=params,
                data=data,
                timeout=timeout,
                allow_redirects=True
            )
            elapsed = time.time() - start_time

            return {
                "success": True,
                "status_code": resp.status_code,
                "url": resp.url,
                "elapsed_seconds": round(elapsed, 3),
                "content_length": len(resp.text),
                "content": resp.text[:5000],  # Limit content size
                "headers": dict(resp.headers),
            }

        except requests.Timeout:
            elapsed = time.time() - start_time
            return {
                "success": True,  # Timeout can indicate time-based SQLi
                "status_code": None,
                "url": url,
                "elapsed_seconds": round(elapsed, 3),
                "content": "",
                "timeout": True,
                "error": "Request timed out"
            }

        except Exception as e:
            elapsed = time.time() - start_time
            return {
                "success": False,
                "status_code": None,
                "url": url,
                "elapsed_seconds": round(elapsed, 3),
                "content": "",
                "error": str(e)
            }


# Global session instance
_http_session: Optional[HTTPSession] = None


def get_session() -> HTTPSession:
    """Get or create HTTP session."""
    global _http_session
    if _http_session is None:
        _http_session = HTTPSession(settings.target_url)
    return _http_session


def reset_session():
    """Reset HTTP session."""
    global _http_session
    _http_session = None


class HTTPRequestInput(BaseModel):
    """Input schema for HTTP request tool."""
    method: str = Field(default="GET", description="HTTP method (GET or POST)")
    path: str = Field(description="URL path relative to target base URL")
    params: Optional[Dict[str, str]] = Field(default=None, description="Query parameters")
    data: Optional[Dict[str, str]] = Field(default=None, description="POST form data")


@tool("http_request", args_schema=HTTPRequestInput)
def http_request_tool(
    method: str = "GET",
    path: str = "/",
    params: Optional[Dict[str, str]] = None,
    data: Optional[Dict[str, str]] = None
) -> str:
    """
    Make an HTTP request to the target web application.

    Use this tool to send requests with SQL injection payloads.
    The session is pre-authenticated with DVWA.

    Args:
        method: HTTP method (GET or POST)
        path: URL path (e.g., /vulnerabilities/sqli/)
        params: Query parameters as dict (for GET requests with payloads)
        data: Form data as dict (for POST requests)

    Returns:
        Response details including status code, content, and timing.
    """
    session = get_session()

    # Ensure we're authenticated
    if not session.authenticated:
        if not session.login():
            return "Error: Failed to authenticate with DVWA. Please check credentials."

    result = session.request(method, path, params, data)

    # Format response for agent
    response_text = f"""
HTTP Response:
- Status Code: {result.get('status_code')}
- URL: {result.get('url')}
- Response Time: {result.get('elapsed_seconds')}s
- Content Length: {result.get('content_length', 0)} chars
- Timeout: {result.get('timeout', False)}

Response Body (truncated):
{result.get('content', '')[:2000]}
"""
    return response_text


# Create a simple wrapper for direct tool use
class HTTPRequestTool:
    """Wrapper class for HTTP request functionality."""

    def __init__(self):
        self.tool = http_request_tool

    def __call__(self, *args, **kwargs):
        return http_request_tool(*args, **kwargs)

    @staticmethod
    def get_session() -> HTTPSession:
        return get_session()

    @staticmethod
    def reset():
        reset_session()
