"""Orchestrator - Main coordination engine for PENTIT."""

import asyncio
from typing import Dict, Any, Optional, List, Callable
from datetime import datetime
from enum import Enum
import json
from pathlib import Path

from pentit.utils.logger import get_logger
from pentit.config import get_config
from pentit.core.memory import Memory
from pentit.core.hooks import HookSystem
from pentit.ai import AIProvider, ReasoningEngine, ContextManager, ToolCalling
from pentit.ai.prompt_engineering import get_prompt_engine
from pentit.recon.passive import PassiveRecon
from pentit.recon.active import ActiveRecon
from pentit.scanning.port_scanner import PortScanner
from pentit.vulns.cve_scanner import CVEScanner
from pentit.vulns.web_vulns import WebVulnScanner
from pentit.vulns.network_vulns import NetworkVulnScanner

class Phase(Enum):
    """Penetration testing phases."""
    RECON = "recon"
    SCANNING = "scanning"
    ENUMERATION = "enumeration"
    VULNERABILITY = "vulnerability"
    EXPLOITATION = "exploitation"
    POST_EXPLOITATION = "post_exploitation"
    REPORTING = "reporting"

class Status(Enum):
    """Task status."""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"

class PhaseResult:
    """Result of a phase execution."""
    
    def __init__(self, phase: Phase):
        self.phase = phase
        self.status = Status.PENDING
        self.start_time = datetime.now()
        self.end_time: Optional[datetime] = None
        self.findings: List[Dict[str, Any]] = []
        self.targets: List[Dict[str, Any]] = []
        self.data: Dict[str, Any] = {}
        self.error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "phase": self.phase.value,
            "status": self.status.value,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "findings_count": len(self.findings),
            "targets_count": len(self.targets),
            "data": self.data,
            "error": self.error,
        }

class Orchestrator:
    """Main orchestrator for coordinating penetration testing operations."""

    def __init__(self, target: str, options: Optional[Dict[str, Any]] = None):
        self.target = target
        self.options = options or {}
        self.config = get_config()
        self.logger = get_logger("orchestrator")
        
        self.session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.start_time = datetime.now()
        
        self.memory = Memory(self.session_id)
        self.hooks = HookSystem()
        self.tool_calling = ToolCalling()
        
        self.ai_provider: Optional[AIProvider] = None
        self.reasoning_engine: Optional[ReasoningEngine] = None
        self.context_manager: Optional[ContextManager] = None
        self.prompt_engine = get_prompt_engine()
        
        self.current_phase: Optional[Phase] = None
        self.phase_results: Dict[Phase, PhaseResult] = {}
        
        self.results: Dict[str, Any] = {
            "session_id": self.session_id,
            "target": self.target,
            "start_time": self.start_time.isoformat(),
            "phases": {},
        }
        
        self._initialized = False
        self._running = False
        self._stopped = False

    def initialize(self):
        """Initialize the orchestrator and all components."""
        if self._initialized:
            return
        
        self.logger.banner(f"Initializing PENTIT for target: {self.target}")
        
        self._initialize_ai()
        self._setup_hooks()
        self._load_session()
        
        self._initialized = True
        self.logger.success(f"Initialized session {self.session_id}")

    def _initialize_ai(self):
        """Initialize AI components."""
        try:
            self.ai_provider = AIProvider()
            self.ai_provider.initialize()
            self.reasoning_engine = ReasoningEngine(self.ai_provider)
            self.context_manager = ContextManager()
            self.logger.info("AI components initialized")
        except Exception as e:
            self.logger.warning(f"AI initialization failed: {e}")

    def _setup_hooks(self):
        """Setup event hooks."""
        self.hooks.register("phase_start", self._on_phase_start)
        self.hooks.register("phase_complete", self._on_phase_complete)
        self.hooks.register("finding_discovered", self._on_finding_discovered)

    def _on_phase_start(self, phase: Phase):
        """Hook called when a phase starts."""
        self.logger.debug(f"Phase {phase.value} started")

    def _on_phase_complete(self, phase_result: PhaseResult):
        """Hook called when a phase completes."""
        self.logger.debug(f"Phase {phase_result.phase.value} completed")

    def _on_finding_discovered(self, finding: Dict[str, Any]):
        """Hook called when a finding is discovered."""
        self.logger.info(f"New finding: {finding.get('title', 'Unknown')}")

    def _load_session(self):
        """Load previous session if exists."""
        session_dir = Path.home() / ".pentit" / "sessions" / self.session_id
        if session_dir.exists():
            self.memory.load_from_disk(session_dir)
            self.logger.info(f"Loaded previous session from {session_dir}")

    def _save_session(self):
        """Save current session state."""
        session_dir = Path.home() / ".pentit" / "sessions" / self.session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        
        self.memory.save_to_disk(session_dir)
        
        state_file = session_dir / "state.json"
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)

    def run(self) -> Dict[str, Any]:
        """Execute the full penetration testing pipeline."""
        self.initialize()
        self._running = True
        
        try:
            self.logger.info("Starting penetration testing pipeline...")
            
            phases = [
                Phase.RECON,
                Phase.SCANNING,
                Phase.ENUMERATION,
                Phase.VULNERABILITY,
            ]
            
            if self.config.exploit.auto_exploit:
                phases.extend([Phase.EXPLOITATION, Phase.POST_EXPLOITATION])
            
            phases.append(Phase.REPORTING)
            
            for phase in phases:
                if self._stopped:
                    self.logger.info("Pipeline stopped by user")
                    break
                
                self._run_phase(phase)
                
                if self.config.session.auto_save:
                    self._save_session()
            
            self.results["status"] = "completed"
            self.results["end_time"] = datetime.now().isoformat()
            
        except Exception as e:
            self.logger.error(f"Pipeline failed: {e}")
            self.results["status"] = "failed"
            self.results["error"] = str(e)
        finally:
            self._running = False
            self._save_session()
        
        return self.results

    def _run_phase(self, phase: Phase):
        """Run a specific phase of the pipeline."""
        self.current_phase = phase
        
        phase_result = PhaseResult(phase)
        phase_result.status = Status.RUNNING
        self.phase_results[phase] = phase_result
        
        self.hooks.trigger("phase_start", phase)
        self.logger.info(f"Starting Phase: {phase.value}")
        
        try:
            phase_method = getattr(self, f"_phase_{phase.value}", None)
            if phase_method:
                phase_method(phase_result)
            else:
                self._phase_default(phase_result)
            
            phase_result.status = Status.COMPLETED
            self.logger.success(f"Completed Phase: {phase.value}")
            
        except Exception as e:
            phase_result.status = Status.FAILED
            phase_result.error = str(e)
            self.logger.error(f"Phase {phase.value} failed: {e}")
        
        finally:
            phase_result.end_time = datetime.now()
            self.hooks.trigger("phase_complete", phase_result)
            self.results["phases"][phase.value] = phase_result.to_dict()

    def _phase_recon(self, result: PhaseResult):
        """Execute reconnaissance phase."""
        self.logger.info("Performing reconnaissance...")
        
        async def run_recon():
            passive = PassiveRecon(self.target)
            active = ActiveRecon(self.target)
            
            passive_results = await passive.run()
            active_results = await active.run()
            
            return {**passive_results, **active_results}
        
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            result.data = loop.run_until_complete(run_recon())
            loop.close()
            
            result.targets = [{"type": "host", "value": self.target}]
            self.memory.remember("recon_results", result.data)
            self.logger.info(f"Found {len(result.data.get('subdomains', []))} subdomains")
        except Exception as e:
            self.logger.error(f"Recon failed: {e}")
            result.error = str(e)
            result.data = {}

    def _phase_scanning(self, result: PhaseResult):
        """Execute scanning phase."""
        self.logger.info("Performing port scanning...")
        
        async def run_scan():
            scanner = PortScanner(self.target)
            ports = await scanner.scan_common_ports()
            return scanner.get_scan_summary()
        
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            scan_data = loop.run_until_complete(run_scan())
            loop.close()
            
            result.data = scan_data
            result.targets = [
                {"type": "port", "value": p} 
                for p in scan_data.get("open_port_details", [])
            ]
            self.memory.remember("scan_results", result.data)
            self.logger.info(f"Found {scan_data.get('open_ports', 0)} open ports")
        except Exception as e:
            self.logger.error(f"Scanning failed: {e}")
            result.error = str(e)
            result.data = {"open_ports": 0, "open_port_details": []}

    def _phase_enumeration(self, result: PhaseResult):
        """Execute enumeration phase."""
        self.logger.info("Performing enumeration...")
        result.data = {
            "web_dirs": [],
            "parameters": [],
            "services": {},
        }

    def _phase_vulnerability(self, result: PhaseResult):
        """Execute vulnerability assessment phase."""
        self.logger.info("Assessing vulnerabilities...")
        
        async def run_vuln_scan():
            scan_data = self.phase_results.get(Phase.SCANNING, None)
            findings = []
            services = []
            
            if scan_data and scan_data.data.get("open_port_details"):
                for port_info in scan_data.data["open_port_details"]:
                    services.append({
                        "service": port_info.get("service", "unknown"),
                        "port": port_info.get("port"),
                        "version": ""
                    })
            
            cve_scanner = CVEScanner(self.target)
            cves = await cve_scanner.scan_services(services)
            findings.extend([
                {
                    "type": "cve",
                    "title": c.cve_id,
                    "severity": c.severity,
                    "cvss": c.cvss,
                    "description": c.description
                }
                for c in cves
            ])
            
            for port_info in scan_data.data.get("open_port_details", []) if scan_data else []:
                if port_info.get("service") in ["http", "https"]:
                    url = f"http://{self.target}:{port_info['port']}"
                    web_scanner = WebVulnScanner(self.target)
                    web_vulns = await web_scanner.scan(url)
                    findings.extend([
                        {
                            "type": "web",
                            "title": v.vuln_type,
                            "severity": v.severity,
                            "cvss": v.cvss,
                            "description": v.description,
                            "url": v.url
                        }
                        for v in web_vulns
                    ])
            
            return {
                "cves": cves,
                "web_vulns": findings,
                "network_vulns": []
            }
        
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            vuln_data = loop.run_until_complete(run_vuln_scan())
            loop.close()
            
            result.data = vuln_data
            result.findings = vuln_data.get("web_vulns", [])
            self.memory.remember("vuln_results", result.data)
            self.logger.info(f"Found {len(result.findings)} vulnerabilities")
        except Exception as e:
            self.logger.error(f"Vulnerability scanning failed: {e}")
            result.error = str(e)
            result.data = {"cves": [], "web_vulns": [], "network_vulns": []}

    def _phase_exploitation(self, result: PhaseResult):
        """Execute exploitation phase."""
        self.logger.info("Attempting exploitation...")
        result.data = {
            "exploits_attempted": 0,
            "exploits_successful": 0,
            "shells_obtained": 0,
        }

    def _phase_post_exploitation(self, result: PhaseResult):
        """Execute post-exploitation phase."""
        self.logger.info("Performing post-exploitation...")
        result.data = {
            "credentials": [],
            "pivoted_hosts": [],
            "data_exfiltrated": False,
        }

    def _phase_reporting(self, result: PhaseResult):
        """Execute reporting phase."""
        self.logger.info("Generating report...")
        result.data = {
            "report_path": None,
            "executive_summary": "",
            "technical_details": {},
        }

    def _phase_default(self, result: PhaseResult):
        """Default phase execution."""
        self.logger.debug(f"Running default handler for {result.phase.value}")

    def pause(self):
        """Pause the current session."""
        if self._running:
            self.logger.info("Pausing session...")
            self._running = False

    def resume(self):
        """Resume a paused session."""
        if not self._running and self.current_phase:
            self.logger.info("Resuming session...")
            self._running = True

    def stop(self):
        """Stop the current session."""
        self.logger.info("Stopping session...")
        self._stopped = True
        self._running = False

    def get_results(self) -> Dict[str, Any]:
        """Get current results."""
        return self.results

    def get_status(self) -> Dict[str, Any]:
        """Get current status."""
        return {
            "session_id": self.session_id,
            "phase": self.current_phase.value if self.current_phase else None,
            "target": self.target,
            "status": self.results.get("status", "running"),
            "running": self._running,
        }

    def add_finding(self, finding: Dict[str, Any]):
        """Add a finding to the current phase result."""
        if self.current_phase and self.current_phase in self.phase_results:
            self.phase_results[self.current_phase].findings.append(finding)
        
        self.memory.add_finding(finding)
        self.hooks.trigger("finding_discovered", finding)

    def get_findings(self) -> List[Dict[str, Any]]:
        """Get all findings from all phases."""
        findings = []
        for phase_result in self.phase_results.values():
            findings.extend(phase_result.findings)
        return findings
