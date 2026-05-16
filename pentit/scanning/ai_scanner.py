"""AI-Enhanced Scanner Module."""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass

from pentit.utils.logger import get_logger
from pentit.config import get_config
from pentit.ai import ReasoningEngine, AIProvider

@dataclass
class ScanRecommendation:
    """AI-generated scan recommendation."""
    port_range: str
    priority: int
    reason: str
    techniques: List[str]

class AIScanner:
    """AI-enhanced network scanner with intelligent port selection."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("scanner.ai")
        
        self.ai_provider: Optional[AIProvider] = None
        self.reasoning_engine: Optional[ReasoningEngine] = None

    def initialize_ai(self):
        """Initialize AI components."""
        try:
            self.ai_provider = AIProvider()
            self.ai_provider.initialize()
            self.reasoning_engine = ReasoningEngine(self.ai_provider)
            self.logger.info("AI scanner initialized")
        except Exception as e:
            self.logger.warning(f"AI initialization failed: {e}")

    async def smart_scan(
        self,
        initial_ports: Optional[List[int]] = None,
        services: Optional[List[str]] = None,
    ) -> ScanRecommendation:
        """Generate intelligent scan based on discovered services."""
        self.logger.info("Performing AI-enhanced smart scan...")
        
        if not self.reasoning_engine:
            self.initialize_ai()
        
        if initial_ports and services:
            recommendation = self._analyze_and_recommend(initial_ports, services)
        else:
            recommendation = self._default_recommendation()
        
        return recommendation

    def _analyze_and_recommend(
        self,
        ports: List[int],
        services: List[str],
    ) -> ScanRecommendation:
        """Analyze discovered services and recommend next scan."""
        high_priority_ports = []
        medium_priority_ports = []
        
        for port, service in zip(ports, services):
            if service in ["http", "https", "http-proxy"]:
                high_priority_ports.extend([8000, 8080, 8443, 8888, 9000])
            elif service in ["ssh", "telnet"]:
                high_priority_ports.extend([22, 23, 2222])
            elif service in ["smtp", "pop3", "imap"]:
                high_priority_ports.extend([25, 465, 587, 993, 995])
            elif service in ["mysql", "postgresql", "mongodb", "redis"]:
                high_priority_ports.extend([3306, 5432, 27017, 6379])
            elif service in ["rdp", "vnc"]:
                high_priority_ports.extend([3389, 5900, 5901])
        
        unique_ports = list(set(high_priority_ports))
        
        return ScanRecommendation(
            port_range=",".join(map(str, unique_ports[:20])),
            priority=1,
            reason="Based on discovered services",
            techniques=["service-specific", "version-detection", "tls-analysis"],
        )

    def _default_recommendation(self) -> ScanRecommendation:
        """Get default scan recommendation."""
        return ScanRecommendation(
            port_range="1-1000",
            priority=5,
            reason="Default comprehensive scan",
            techniques=["tcp-connect", "service-detection"],
        )

    async def analyze_vulnerability_context(
        self,
        service: str,
        version: Optional[str],
    ) -> List[str]:
        """Analyze vulnerability context for a service."""
        if not self.reasoning_engine:
            return []
        
        attack_vectors = []
        
        if service == "http":
            attack_vectors = [
                "SQL Injection",
                "XSS",
                "CSRF",
                "LFI/RFI",
                "Command Injection",
            ]
        elif service == "ssh":
            attack_vectors = [
                "Bruteforce",
                "Key Exchange Attacks",
                "User Enumeration",
            ]
        elif service == "mysql":
            attack_vectors = [
                "SQL Injection",
                "Authentication Bypass",
                "Privilege Escalation",
            ]
        elif service == "redis":
            attack_vectors = [
                "Unauthorized Access",
                "Command Injection",
                "Data Exfiltration",
            ]
        
        return attack_vectors

    def suggest_next_steps(self, findings: List[Dict[str, Any]]) -> List[str]:
        """Suggest next steps based on findings."""
        steps = []
        
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        
        for finding in findings:
            severity = finding.get("severity", "low")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        if severity_counts["critical"] > 0:
            steps.append("Immediate exploitation of critical vulnerabilities")
            steps.append("Isolate affected systems")
        elif severity_counts["high"] > 0:
            steps.append("Prioritize high-severity findings")
            steps.append("Begin exploitation phase")
        else:
            steps.append("Continue with deeper enumeration")
            steps.append("Look for additional attack vectors")
        
        return steps
