#!/usr/bin/env python3
"""
SQLi Agent CLI
==============

Command-line interface for the SQL Injection detection agent.
Run autonomous penetration testing against web applications.
"""

import sys
import argparse
from pathlib import Path
from datetime import datetime

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from rich.console import Console
from rich.panel import Panel
from rich import print as rprint

console = Console()


def print_banner():
    """Print application banner."""
    banner = """
    +===============================================================+
    |       AGENTIC AI FOR OWASP VULNERABILITY DETECTION            |
    |           SQLi + XSS Detection Agent Framework                |
    |                                                               |
    |  LLM-Powered Multi-Agent Framework for Automated Pentesting   |
    +===============================================================+
    """
    console.print(banner, style="bold blue")


def check_environment():
    """Check if environment is properly configured."""
    from sqli_agent.config import settings

    console.print("\n[bold]Checking environment...[/bold]")

    # Check API keys
    api_keys = settings.validate_api_keys()

    if api_keys["gemini"]:
        console.print("  [OK] Google Gemini API key configured", style="green")
    else:
        console.print("  [--] Google Gemini API key not configured", style="yellow")

    if api_keys["groq"]:
        console.print("  [OK] Groq API key configured", style="green")
    else:
        console.print("  [--] Groq API key not configured", style="yellow")

    if api_keys["openrouter"]:
        console.print("  [OK] OpenRouter API key configured", style="green")
    else:
        console.print("  [--] OpenRouter API key not configured", style="yellow")

    if not any(api_keys.values()):
        console.print("\n[bold red]Error: No LLM API keys configured![/bold red]")
        console.print("Please copy .env.example to .env and add your API keys.")
        console.print("  - OpenRouter (open-source models): https://openrouter.ai/keys")
        console.print("  - Google Gemini: https://aistudio.google.com/")
        console.print("  - Groq: https://console.groq.com/")
        return False

    return True


def run_scan(args):
    """Run vulnerability scan based on selected profile."""
    from sqli_agent.agents import SQLiAgent
    from sqli_agent.reporting import PDFReportGenerator

    target_url = args.target
    provider = args.provider if args.provider != "auto" else None

    console.print(f"\n[bold]Starting vulnerability scan...[/bold]")
    console.print(f"  Target: {target_url}")
    console.print(f"  Profile: {args.vuln_type.upper()}")
    console.print(f"  Provider: {args.provider}")
    console.print(f"  Mode: {'Autonomous Agent' if args.agent_mode else 'Sequential'}")

    # Progress callback
    def on_progress(message: str):
        if message.startswith("[+]"):
            console.print(message, style="green")
        elif message.startswith("[!]") or message.startswith("[-]"):
            console.print(message, style="yellow")
        elif message.startswith("[*]"):
            console.print(message, style="blue")
        else:
            console.print(message)

    # Initialize agent
    agent = SQLiAgent(
        target_url=target_url,
        llm_provider=provider,
        vuln_type=args.vuln_type,
        on_progress=on_progress
    )

    # Run scan
    try:
        if args.agent_mode:
            session = agent.run_with_agent()
        else:
            session = agent.run()

        # Save results
        if args.output:
            results_path = agent.save_results(args.output)
        else:
            results_path = agent.save_results()

        # Generate PDF report
        if not args.no_report:
            console.print("\n[bold]Generating PDF report...[/bold]")
            report_gen = PDFReportGenerator()
            pdf_path = report_gen.generate(session.to_dict())
            console.print(f"[green]Report saved to: {pdf_path}[/green]")

        console.print("\n[bold green]Scan completed successfully![/bold green]")

    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[bold red]Error during scan: {e}[/bold red]")
        if args.debug:
            import traceback
            traceback.print_exc()
        sys.exit(1)

def list_payloads(args):
    """List available payloads."""
    from sqli_agent.payloads import get_all_payloads, load_payloads

    data = load_payloads(vuln_type=args.vuln_type)
    payloads = get_all_payloads(vuln_type=args.vuln_type)

    console.print(f"\n[bold]Available {args.vuln_type.upper()} Payloads[/bold]")
    console.print(f"Total: {len(payloads)} payloads\n")

    for technique in data["payloads"].keys():
        tech_payloads = [p for p in payloads if p["technique"] == technique]
        console.print(f"\n[bold cyan]{technique.upper()}[/bold cyan] ({len(tech_payloads)} payloads)")
        console.print(f"  {data['payloads'][technique]['description']}")

        if args.verbose:
            for p in tech_payloads:
                console.print(f"  [{p['id']}] {p['payload'][:60]}...")

def test_connection(args):
    """Test connection to target."""
    import requests

    target = args.target
    console.print(f"\n[bold]Testing connection to {target}...[/bold]")

    try:
        resp = requests.get(target, timeout=10)
        console.print(f"  Status: {resp.status_code}", style="green")
        console.print(f"  Content-Type: {resp.headers.get('Content-Type', 'N/A')}")

        if "DVWA" in resp.text or "Damn Vulnerable" in resp.text:
            console.print("  [green][OK] DVWA detected![/green]")
        else:
            console.print("  [yellow][!] DVWA not detected in response[/yellow]")

    except requests.exceptions.ConnectionError:
        console.print("  [red][X] Connection failed - is the target running?[/red]")
    except Exception as e:
        console.print(f"  [red][X] Error: {e}[/red]")


def sync_xss_dataset(args):
    """Sync XSS payload dataset from a single standard source."""
    from sqli_agent.payloads import sync_xss_payloads, write_xss_payloads

    console.print("\n[bold]Synchronizing XSS payload dataset from standard source...[/bold]")

    try:
        dataset, summary = sync_xss_payloads()

        if args.dry_run:
            console.print("[cyan]Dry run enabled: dataset file not updated.[/cyan]")
        else:
            path = write_xss_payloads(dataset)
            console.print(f"[green]Updated dataset:[/green] {path}")

        console.print(f"Fetched from {len(summary['fetched_from'])} source(s).")
        if summary["failed_sources"]:
            console.print(f"[yellow]Failed sources:[/yellow] {len(summary['failed_sources'])}")
            for src in summary["failed_sources"]:
                console.print(f"  - {src}")

        console.print(f"Raw candidates: {summary['raw_candidates']}")
        console.print(f"Lab-safe candidates: {summary['lab_safe_candidates']}")
        console.print("[green]Sync completed.[/green]")
    except Exception as e:
        console.print(f"[bold red]Sync failed: {e}[/bold red]")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Agentic Vulnerability Scanner - SQLi and XSS",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py scan -t http://localhost:8080/DVWA/
  python main.py scan -t http://localhost:8080/DVWA/ -p gemini
    python main.py scan -t http://localhost:8080/DVWA/ -p openrouter --vuln-type xss
  python main.py scan -t http://localhost:8080/DVWA/ --agent-mode
  python main.py payloads --verbose
  python main.py test -t http://localhost:8080/DVWA/

For more information, visit: https://github.com/your-repo/sqli-agent
        """
    )

    parser.add_argument("--debug", action="store_true", help="Enable debug output")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Run vulnerability scan")
    scan_parser.add_argument(
        "-t", "--target",
        default="http://localhost:8080/DVWA/",
        help="Target URL (default: http://localhost:8080/DVWA/)"
    )
    scan_parser.add_argument(
        "-p", "--provider",
        choices=["auto", "gemini", "groq", "openrouter"],
        default="auto",
        help="LLM provider (default: auto)"
    )
    scan_parser.add_argument(
        "--vuln-type",
        choices=["sqli", "xss"],
        default="sqli",
        help="Vulnerability profile to test (default: sqli)"
    )
    scan_parser.add_argument(
        "-o", "--output",
        help="Output file for JSON results"
    )
    scan_parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip PDF report generation"
    )
    scan_parser.add_argument(
        "--agent-mode",
        action="store_true",
        help="Run in fully autonomous agent mode"
    )
    scan_parser.set_defaults(func=run_scan)

    # Payloads command
    payloads_parser = subparsers.add_parser("payloads", help="List available payloads")
    payloads_parser.add_argument(
        "--vuln-type",
        choices=["sqli", "xss"],
        default="sqli",
        help="Payload profile to show (default: sqli)"
    )
    payloads_parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show full payload details"
    )
    payloads_parser.set_defaults(func=list_payloads)

    # Test command
    test_parser = subparsers.add_parser("test", help="Test connection to target")
    test_parser.add_argument(
        "-t", "--target",
        default="http://localhost:8080/DVWA/",
        help="Target URL to test"
    )
    test_parser.set_defaults(func=test_connection)

    # Sync XSS dataset command
    sync_parser = subparsers.add_parser("sync-xss", help="Sync XSS payload dataset from standard source")
    sync_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and process sources without writing file"
    )
    sync_parser.set_defaults(func=sync_xss_dataset)

    # Parse arguments
    args = parser.parse_args()

    # Print banner
    print_banner()

    # Run command
    if args.command:
        # Commands that don't need API keys
        if args.command in ["payloads", "test", "sync-xss"]:
            args.func(args)
        else:
            # Check environment for commands that need API keys
            if check_environment():
                args.func(args)
            else:
                sys.exit(1)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
