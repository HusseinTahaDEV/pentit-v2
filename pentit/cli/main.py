"""CLI - Command-line interface for PENTIT."""

import sys
import argparse
import asyncio
from typing import Optional, List
from pathlib import Path

from pentit import __version__
from pentit.utils.logger import get_logger, Colors
from pentit.config import get_config, Config
from pentit.core import Orchestrator, SessionManager
from pentit.recon.passive import PassiveRecon
from pentit.recon.active import ActiveRecon
from pentit.vulns import CVEScanner, WebVulnScanner
from pentit.reports import ReportGenerator

class CLI:
    """Main CLI interface for PENTIT."""

    def __init__(self):
        self.logger = get_logger("cli")
        self.config: Optional[Config] = None

    def run(self, args: Optional[List[str]] = None):
        """Run the CLI."""
        parser = self._create_parser()
        parsed_args = parser.parse_args(args)
        
        if parsed_args.version:
            self.print_version()
            return 0
        
        if parsed_args.config:
            self.print_config()
            return 0
        
        if not hasattr(parsed_args, 'target') or not parsed_args.target:
            if parsed_args.command in ['session', 'report']:
                pass
            else:
                parser.print_help()
                return 1
        
        self.config = get_config()
        
        if parsed_args.debug:
            self.config.debug = True
        
        if parsed_args.verbose:
            self.config.verbose = True
        
        return self._execute_command(parsed_args)

    def _create_parser(self) -> argparse.ArgumentParser:
        """Create argument parser."""
        parser = argparse.ArgumentParser(
            prog="pentit",
            description="PENTIT - Autonomous AI Penetration Testing Framework",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        
        parser.add_argument(
            "--version", "-v",
            action="store_true",
            help="Show version information",
        )
        
        parser.add_argument(
            "--config",
            action="store_true",
            help="Show current configuration",
        )
        
        parser.add_argument(
            "--debug",
            action="store_true",
            help="Enable debug mode",
        )
        
        parser.add_argument(
            "--verbose",
            action="store_true",
            help="Enable verbose output",
        )
        
        subparsers = parser.add_subparsers(dest="command", help="Available commands")
        
        self._add_scan_command(subparsers)
        self._add_recon_command(subparsers)
        self._add_vuln_command(subparsers)
        self._add_exploit_command(subparsers)
        self._add_report_command(subparsers)
        self._add_session_command(subparsers)
        
        return parser

    def _add_scan_command(self, subparsers):
        """Add scan command."""
        scan_parser = subparsers.add_parser(
            "scan",
            help="Perform full penetration test scan",
        )
        scan_parser.add_argument("target", help="Target (IP, hostname, or URL)")
        scan_parser.add_argument("--full-recon", action="store_true", help="Enable full reconnaissance")
        scan_parser.add_argument("--ai-enhanced", action="store_true", help="Enable AI-enhanced scanning")
        scan_parser.add_argument("--stealth", action="store_true", help="Enable stealth mode")
        scan_parser.add_argument("--output", "-o", help="Output file for results")

    def _add_recon_command(self, subparsers):
        """Add recon command."""
        recon_parser = subparsers.add_parser(
            "recon",
            help="Perform reconnaissance only",
        )
        recon_parser.add_argument("target", help="Target (IP, hostname, or URL)")
        recon_parser.add_argument("--passive", action="store_true", help="Passive reconnaissance only")
        recon_parser.add_argument("--subdomains", action="store_true", help="Enumerate subdomains")

    def _add_vuln_command(self, subparsers):
        """Add vuln command."""
        vuln_parser = subparsers.add_parser(
            "vuln",
            help="Perform vulnerability assessment",
        )
        vuln_parser.add_argument("target", help="Target (IP, hostname, or URL)")
        vuln_parser.add_argument("--cve", help="Scan for specific CVE")
        vuln_parser.add_argument("--web", action="store_true", help="Web vulnerability scan")
        vuln_parser.add_argument("--network", action="store_true", help="Network vulnerability scan")

    def _add_exploit_command(self, subparsers):
        """Add exploit command."""
        exploit_parser = subparsers.add_parser(
            "exploit",
            help="Exploit vulnerabilities",
        )
        exploit_parser.add_argument("target", help="Target")
        exploit_parser.add_argument("--vuln-id", help="Specific vulnerability ID to exploit")
        exploit_parser.add_argument("--list", action="store_true", help="List available exploits")

    def _add_report_command(self, subparsers):
        """Add report command."""
        report_parser = subparsers.add_parser(
            "report",
            help="Generate report from session",
        )
        report_parser.add_argument("session", nargs="?", help="Session ID")
        report_parser.add_argument("--format", "-f", choices=["markdown", "html", "json", "pdf"], default="markdown")
        report_parser.add_argument("--output", "-o", help="Output file")

    def _add_session_command(self, subparsers):
        """Add session management commands."""
        session_parser = subparsers.add_parser(
            "session",
            help="Manage sessions",
        )
        session_parser.add_argument("action", choices=["list", "resume", "delete"], help="Session action")
        session_parser.add_argument("session_id", nargs="?", help="Session ID")

    def _execute_command(self, args) -> int:
        """Execute the parsed command."""
        command = args.command
        
        try:
            if command == "scan":
                return self._cmd_scan(args)
            elif command == "recon":
                return self._cmd_recon(args)
            elif command == "vuln":
                return self._cmd_vuln(args)
            elif command == "exploit":
                return self._cmd_exploit(args)
            elif command == "report":
                return self._cmd_report(args)
            elif command == "session":
                return self._cmd_session(args)
            else:
                self.logger.error("No command specified")
                return 1
        except Exception as e:
            self.logger.error(f"Command failed: {e}")
            if args.debug:
                import traceback
                traceback.print_exc()
            return 1

    def _cmd_scan(self, args) -> int:
        """Execute scan command."""
        self.logger.banner(f"Starting scan on {args.target}")
        
        orchestrator = Orchestrator(args.target, vars(args))
        results = orchestrator.run()
        
        self.logger.success("Scan completed!")
        self._print_summary(results)
        
        if args.output:
            self._save_results(results, args.output)
        
        return 0

    def _cmd_recon(self, args) -> int:
        """Execute recon command."""
        self.logger.banner(f"Starting reconnaissance on {args.target}")
        
        async def run_recon():
            results = {"target": args.target, "passive": {}, "active": {}}
            
            if not args.passive:
                self.logger.info("Running passive reconnaissance...")
                passive = PassiveRecon(args.target)
                results["passive"] = await passive.run()
            
            self.logger.info("Running active reconnaissance...")
            active = ActiveRecon(args.target)
            results["active"] = await active.run()
            
            return results
        
        results = asyncio.run(run_recon())
        
        self.logger.success("Reconnaissance completed!")
        self._print_recon_summary(results)
        
        if args.output:
            self._save_results(results, args.output)
        
        return 0

    def _cmd_vuln(self, args) -> int:
        """Execute vuln command."""
        self.logger.banner(f"Starting vulnerability assessment on {args.target}")
        
        async def run_vuln_scan():
            results = {"target": args.target, "cves": [], "web_vulns": []}
            
            if args.web or not args.network:
                self.logger.info("Running web vulnerability scan...")
                scanner = WebVulnScanner(args.target)
                url = f"http://{args.target}" if not args.target.startswith("http") else args.target
                vulns = await scanner.scan(url)
                results["web_vulns"] = [
                    {"type": v.vuln_type, "severity": v.severity, "cvss": v.cvss, "description": v.description}
                    for v in vulns
                ]
            
            if args.network or not args.web:
                self.logger.info("Running CVE scan...")
                scanner = CVEScanner(args.target)
                services = [{"service": "http", "version": "2.4.41"}]
                cves = await scanner.scan_services(services)
                results["cves"] = [
                    {"id": c.cve_id, "cvss": c.cvss, "severity": c.severity, "description": c.description}
                    for c in cves
                ]
            
            return results
        
        results = asyncio.run(run_vuln_scan())
        
        self.logger.success("Vulnerability assessment completed!")
        self._print_vuln_summary(results)
        
        if args.output:
            self._save_results(results, args.output)
        
        return 0

    def _cmd_exploit(self, args) -> int:
        """Execute exploit command."""
        self.logger.banner(f"Starting exploitation on {args.target}")
        self.logger.info("Exploitation module not yet implemented")
        return 0

    def _cmd_report(self, args) -> int:
        """Execute report command."""
        if not args.session:
            self.logger.error("Session ID required for report generation")
            return 1
        
        self.logger.banner(f"Generating report for session {args.session}")
        
        session_mgr = SessionManager()
        session_data = session_mgr.get_session(args.session)
        
        if not session_data:
            self.logger.error(f"Session {args.session} not found")
            return 1
        
        target = session_data.get("target", "unknown")
        generator = ReportGenerator(args.session, target)
        
        for phase_name, phase_data in session_data.get("phases", {}).items():
            for finding in phase_data.get("findings", []):
                generator.add_finding(finding)
        
        if args.format == "markdown":
            output = generator.generate_markdown(args.output)
            self.logger.success("Markdown report generated")
        elif args.format == "html":
            output = generator.generate_html(args.output)
            self.logger.success("HTML report generated")
        elif args.format == "json":
            output = generator.generate_json(args.output)
            self.logger.success("JSON report generated")
        else:
            self.logger.error(f"Unsupported format: {args.format}")
            return 1
        
        if args.output:
            self.logger.info(f"Report saved to {args.output}")
        else:
            print(output)
        
        return 0

    def _cmd_session(self, args) -> int:
        """Execute session management command."""
        action = args.action
        
        if action == "list":
            self._list_sessions()
        elif action == "resume":
            if not args.session_id:
                self.logger.error("Session ID required")
                return 1
            self._resume_session(args.session_id)
        elif action == "delete":
            if not args.session_id:
                self.logger.error("Session ID required")
                return 1
            self._delete_session(args.session_id)
        
        return 0

    def _list_sessions(self):
        """List all sessions."""
        session_mgr = SessionManager()
        sessions = session_mgr.list_sessions()
        
        if not sessions:
            self.logger.info("No sessions found")
            return
        
        print(f"\n{Colors.CYAN}{'=' * 80}{Colors.RESET}")
        print(f"{Colors.CYAN}{'SESSIONS'.center(80)}{Colors.RESET}")
        print(f"{Colors.CYAN}{'=' * 80}{Colors.RESET}")
        print(f"{'Session ID':<25} {'Target':<20} {'Status':<10} {'Findings':<10}")
        print(f"{'-' * 80}")
        
        for session in sessions:
            print(f"{session.session_id:<25} {session.target:<20} {session.status:<10} {session.findings_count:<10}")
        
        print(f"{Colors.CYAN}{'=' * 80}{Colors.RESET}\n")

    def _resume_session(self, session_id: str):
        """Resume a session."""
        session_mgr = SessionManager()
        if not session_mgr.session_exists(session_id):
            self.logger.error(f"Session {session_id} not found")
            return
        
        self.logger.info(f"Resuming session {session_id}")
        session_data = session_mgr.get_session(session_id)
        self._print_summary(session_data)

    def _delete_session(self, session_id: str):
        """Delete a session."""
        session_mgr = SessionManager()
        if session_mgr.delete_session(session_id):
            self.logger.success(f"Deleted session {session_id}")
        else:
            self.logger.error(f"Failed to delete session {session_id}")

    def _print_summary(self, results: dict):
        """Print scan summary."""
        if not results:
            return
        print(f"\n{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        print(f"{Colors.CYAN}{'SCAN SUMMARY'.center(60)}{Colors.RESET}")
        print(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        print(f"Session ID: {results.get('session_id')}")
        print(f"Target: {results.get('target')}")
        print(f"Status: {results.get('status')}")
        print(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}\n")

    def _print_recon_summary(self, results: dict):
        """Print reconnaissance summary."""
        print(f"\n{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        print(f"{Colors.CYAN}{'RECON SUMMARY'.center(60)}{Colors.RESET}")
        print(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        print(f"Target: {results.get('target')}")
        
        passive = results.get("passive", {})
        if passive:
            print(f"\n{Colors.YELLOW}Passive Recon:{Colors.RESET}")
            subdomains = passive.get("subdomains", [])
            print(f"  Subdomains found: {len(subdomains)}")
            if subdomains:
                for sub in subdomains[:5]:
                    print(f"    - {sub}")
                if len(subdomains) > 5:
                    print(f"    ... and {len(subdomains) - 5} more")
            
            dns = passive.get("dns_records", {})
            print(f"  DNS Records: {', '.join(dns.keys())}")
        
        active = results.get("active", {})
        if active:
            print(f"\n{Colors.YELLOW}Active Recon:{Colors.RESET}")
            reverse_dns = active.get("reverse_dns", {})
            if reverse_dns.get("hostname"):
                print(f"  Hostname: {reverse_dns.get('hostname')}")
            ssl = active.get("ssl_info", {})
            if ssl.get("version"):
                print(f"  SSL Version: {ssl.get('version')}")
        
        print(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}\n")

    def _print_vuln_summary(self, results: dict):
        """Print vulnerability assessment summary."""
        print(f"\n{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        print(f"{Colors.CYAN}{'VULNERABILITY SUMMARY'.center(60)}{Colors.RESET}")
        print(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}")
        print(f"Target: {results.get('target')}")
        
        cves = results.get("cves", [])
        web_vulns = results.get("web_vulns", [])
        
        print(f"\n{Colors.YELLOW}CVE Findings: {len(cves)}{Colors.RESET}")
        for cve in cves[:5]:
            print(f"  [{cve.get('severity')}] {cve.get('id')} - CVSS: {cve.get('cvss')}")
        
        print(f"\n{Colors.YELLOW}Web Vulnerabilities: {len(web_vulns)}{Colors.RESET}")
        for vuln in web_vulns[:5]:
            print(f"  [{vuln.get('severity')}] {vuln.get('type')} - CVSS: {vuln.get('cvss')}")
        
        print(f"{Colors.CYAN}{'=' * 60}{Colors.RESET}\n")

    def _save_results(self, results: dict, output: str):
        """Save results to file."""
        import json
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        self.logger.success(f"Results saved to {output}")

    def print_version(self):
        """Print version information."""
        print(f"PENTIT v{__version__}")
        print("Autonomous AI Penetration Testing Framework")

    def print_config(self):
        """Print current configuration."""
        config = get_config()
        print(f"\n{Colors.CYAN}PENTIT Configuration{Colors.RESET}\n")
        print(f"AI Provider: {config.ai.provider}")
        print(f"Model: {config.ai.model}")
        print(f"Max Concurrent: {config.scan.max_concurrent}")
        print(f"Rate Limit: {config.scan.rate_limit}")
        print()

def main():
    """Main entry point."""
    cli = CLI()
    sys.exit(cli.run())

if __name__ == "__main__":
    main()
