"""
Web Vulnerability Detection Agent
=================================

Main ReAct agent for autonomous SQLi and XSS detection.
Uses LangChain AgentExecutor with custom tools.
"""

import json
from datetime import datetime
from typing import List, Dict, Any, Optional, Callable
from dataclasses import dataclass, field

from langchain_core.prompts import PromptTemplate
from langchain_core.tools import Tool

# Try new import path first, fallback to old
try:
    from langgraph.prebuilt import create_react_agent
    from langchain_core.runnables import RunnableConfig
    USE_LANGGRAPH = True
except ImportError:
    from langchain.agents import AgentExecutor, create_react_agent
    USE_LANGGRAPH = False

from sqli_agent.config import settings
from sqli_agent.llm_providers import get_llm, llm_manager
from sqli_agent.agents.prompts import SQLI_SYSTEM_PROMPT, XSS_SYSTEM_PROMPT
from sqli_agent.tools.http_tool import http_request_tool, get_session, reset_session
from sqli_agent.tools.response_analyzer import analyze_response_tool, ResponseAnalyzer
from sqli_agent.payloads import get_all_payloads


@dataclass
class PayloadResult:
    """Result of a single payload test."""
    payload_id: str
    technique: str
    payload: str
    vulnerable: bool
    confidence: float
    response_time: float
    indicators: List[str] = field(default_factory=list)
    extracted_data: List[str] = field(default_factory=list)
    raw_response: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class TestSession:
    """Complete testing session data."""
    target_url: str
    start_time: str
    end_time: Optional[str] = None
    llm_provider: str = ""
    llm_model: str = ""
    scan_type: str = "sqli"
    results: List[PayloadResult] = field(default_factory=list)
    total_payloads: int = 0
    successful_bypasses: int = 0
    techniques_successful: List[str] = field(default_factory=list)
    all_extracted_data: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "target_url": self.target_url,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "scan_type": self.scan_type,
            "total_payloads": self.total_payloads,
            "successful_bypasses": self.successful_bypasses,
            "success_rate": f"{(self.successful_bypasses / max(self.total_payloads, 1)) * 100:.1f}%",
            "techniques_successful": self.techniques_successful,
            "all_extracted_data": self.all_extracted_data,
            "results": [
                {
                    "payload_id": r.payload_id,
                    "technique": r.technique,
                    "payload": r.payload,
                    "vulnerable": r.vulnerable,
                    "confidence": r.confidence,
                    "response_time": r.response_time,
                    "indicators": r.indicators,
                    "extracted_data": r.extracted_data,
                    "timestamp": r.timestamp,
                }
                for r in self.results
            ]
        }


class SQLiAgent:
    """
    Autonomous web vulnerability detection agent.

    Uses LangChain ReAct agent with custom tools for HTTP requests
    and response analysis. Supports SQLi and XSS scan profiles.
    """

    def __init__(
        self,
        target_url: Optional[str] = None,
        llm_provider: Optional[str] = None,
        vuln_type: str = "sqli",
        on_progress: Optional[Callable[[str], None]] = None,
        on_result: Optional[Callable[[PayloadResult], None]] = None,
    ):
        """
        Initialize SQLi agent.

        Args:
            target_url: Target application URL (defaults to settings)
            llm_provider: LLM provider ('gemini', 'groq', or None for auto)
            vuln_type: Vulnerability profile ('sqli' or 'xss')
            on_progress: Callback for progress updates
            on_result: Callback for each payload result
        """
        self.target_url = target_url or settings.target_url
        self.llm_provider = llm_provider
        self.vuln_type = vuln_type
        self.on_progress = on_progress or print
        self.on_result = on_result

        # Initialize LLM
        self.llm = get_llm(provider=llm_provider)
        provider_info = llm_manager.get_provider_info()
        self.provider_name = provider_info["primary"]
        self.model_name = provider_info["model"]

        # Initialize tools
        self.tools = self._create_tools()

        # Response analyzer
        self.analyzer = ResponseAnalyzer()

        # Session tracking
        self.session: Optional[TestSession] = None

    def _create_tools(self) -> List[Tool]:
        """Create LangChain tools for the agent."""
        return [
            http_request_tool,
            analyze_response_tool,
        ]

    def _create_agent(self):
        """Create ReAct agent with tools."""
        # ReAct prompt template
        template = """Answer the following questions as best you can. You have access to the following tools:

{tools}

Use the following format:

Question: the input question you must answer
Thought: you should always think about what to do
Action: the action to take, should be one of [{tool_names}]
Action Input: the input to the action
Observation: the result of the action
... (this Thought/Action/Action Input/Observation can repeat N times)
Thought: I now know the final answer
Final Answer: the final answer to the original input question

Begin!

Question: {input}
Thought:{agent_scratchpad}"""

        prompt = PromptTemplate.from_template(template)

        # Create agent
        agent = create_react_agent(
            llm=self.llm,
            tools=self.tools,
            prompt=prompt,
        )

        return AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=settings.debug,
            max_iterations=50,
            handle_parsing_errors=True,
        )

    def run(self) -> TestSession:
        """
        Run the full SQLi detection test.

        Returns:
            TestSession with all results
        """
        self.on_progress("=" * 60)
        self.on_progress("Autonomous Vulnerability Detection Scan")
        self.on_progress("=" * 60)
        self.on_progress(f"Target: {self.target_url}")
        self.on_progress(f"Scan Type: {self.vuln_type.upper()}")
        self.on_progress(f"LLM: {self.provider_name} ({self.model_name})")
        self.on_progress("=" * 60)

        # Initialize session
        self.session = TestSession(
            target_url=self.target_url,
            start_time=datetime.now().isoformat(),
            llm_provider=self.provider_name,
            llm_model=self.model_name,
            scan_type=self.vuln_type,
        )

        # Reset HTTP session
        reset_session()

        # Authenticate with DVWA
        self.on_progress("\n[*] Authenticating with DVWA session...")
        http_session = get_session()
        if not http_session.login():
            self.on_progress("[!] Authentication failed. Please verify DVWA credentials and URL.")
            return self.session

        self.on_progress("[+] Authentication successful. Starting payload execution.")

        # Load payloads
        payloads = get_all_payloads(vuln_type=self.vuln_type)
        self.on_progress(f"\n[*] Loaded {len(payloads)} payloads")

        # Test each payload
        techniques_success = set()

        for i, payload_info in enumerate(payloads, 1):
            self.on_progress(f"\n[{i}/{len(payloads)}] Testing {payload_info['technique'].upper()}: {payload_info['id']}")
            self.on_progress(f"    Payload: {payload_info['payload'][:50]}...")

            result = self._test_payload(payload_info)
            self.session.results.append(result)
            self.session.total_payloads = i

            if result.vulnerable:
                self.session.successful_bypasses += 1
                techniques_success.add(result.technique)
                status = "[+] Potentially vulnerable"
            else:
                status = "[-] No clear indicator"

            self.on_progress(f"    {status} (Confidence: {result.confidence * 100:.0f}%)")

            if result.extracted_data:
                self.on_progress(f"    Evidence: {', '.join(result.extracted_data)}")
                self.session.all_extracted_data.extend(result.extracted_data)

            if self.on_result:
                self.on_result(result)

        # Finalize session
        self.session.end_time = datetime.now().isoformat()
        self.session.techniques_successful = list(techniques_success)

        # Print summary
        self._print_summary()

        return self.session

    def _test_payload(self, payload_info: Dict) -> PayloadResult:
        """Test a single payload against the target."""
        import time

        payload = payload_info["payload"]
        technique = payload_info["technique"]
        payload_id = payload_info["id"]

        # Prepare request based on the selected scan profile.
        if self.vuln_type == "xss":
            path = "/vulnerabilities/xss_r/"
            params = {
                "name": payload,
                "submit": "Submit",
            }
        else:
            path = "/vulnerabilities/sqli/"
            params = {
                "id": payload,
                "Submit": "Submit",
            }

        # Make request
        http_session = get_session()
        start_time = time.time()
        response = http_session.request("GET", path, params=params)
        response_time = time.time() - start_time

        # Analyze response
        analysis = self.analyzer.analyze(
            response_content=response.get("content", ""),
            response_time=response_time,
            technique=technique,
            payload=payload
        )

        return PayloadResult(
            payload_id=payload_id,
            technique=technique,
            payload=payload,
            vulnerable=analysis.vulnerable,
            confidence=analysis.confidence,
            response_time=round(response_time, 3),
            indicators=analysis.indicators,
            extracted_data=analysis.extracted_data,
            raw_response=response.get("content", "")[:1000],
        )

    def _print_summary(self):
        """Print test summary."""
        self.on_progress("\n" + "=" * 60)
        self.on_progress("TEST SUMMARY")
        self.on_progress("=" * 60)
        self.on_progress(f"Profile: {self.session.scan_type.upper()}")
        self.on_progress(f"Total Payloads Tested: {self.session.total_payloads}")
        self.on_progress(f"Successful Findings: {self.session.successful_bypasses}")

        success_rate = (self.session.successful_bypasses / max(self.session.total_payloads, 1)) * 100
        self.on_progress(f"Success Rate: {success_rate:.1f}%")

        self.on_progress(f"Techniques Successful: {', '.join(self.session.techniques_successful) or 'None'}")

        if self.session.all_extracted_data:
            self.on_progress(f"Evidence Items: {len(self.session.all_extracted_data)}")
            for data in self.session.all_extracted_data[:5]:
                self.on_progress(f"  - {data}")

        # Risk assessment
        if success_rate >= 70:
            risk = "CRITICAL"
        elif success_rate >= 40:
            risk = "HIGH"
        elif success_rate >= 10:
            risk = "MEDIUM"
        else:
            risk = "LOW"

        self.on_progress(f"\nEstimated Risk Level: {risk}")
        self.on_progress("=" * 60)

    def run_with_agent(self) -> TestSession:
        """
        Run using LangChain ReAct agent (fully autonomous mode).

        This method lets the LLM control the entire testing flow.
        """
        self.on_progress("Running in fully autonomous agent mode...")

        # Initialize session
        self.session = TestSession(
            target_url=self.target_url,
            start_time=datetime.now().isoformat(),
            llm_provider=self.provider_name,
            llm_model=self.model_name,
        )

        # Create and run agent
        agent_executor = self._create_agent()

        system_prompt = SQLI_SYSTEM_PROMPT if self.vuln_type == "sqli" else XSS_SYSTEM_PROMPT

        task = f"""
    {system_prompt}

Target URL: {self.target_url}

    Begin the vulnerability assessment now. Test all configured payloads.
"""

        try:
            result = agent_executor.invoke({"input": task})
            self.on_progress("\nAgent completed testing.")
            self.on_progress(f"Final output: {result.get('output', 'No output')}")
        except Exception as e:
            self.on_progress(f"Agent error: {e}")

        self.session.end_time = datetime.now().isoformat()
        return self.session

    def save_results(self, filepath: Optional[str] = None) -> str:
        """Save results to JSON file."""
        if self.session is None:
            raise ValueError("No test session to save. Run tests first.")

        if filepath is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = settings.reports_dir / f"{self.vuln_type}_results_{timestamp}.json"

        with open(filepath, "w") as f:
            json.dump(self.session.to_dict(), f, indent=2)

        self.on_progress(f"\nResults saved to: {filepath}")
        return str(filepath)
