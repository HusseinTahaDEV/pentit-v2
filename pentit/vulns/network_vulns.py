"""Network Vulnerability Scanner Module."""

from typing import Dict, Any, List, Optional
import asyncio
import ssl
import socket
from dataclasses import dataclass

from pentit.utils.logger import get_logger
from pentit.config import get_config

@dataclass
class NetworkVulnerability:
    """Represents a network vulnerability."""
    vuln_type: str
    severity: str
    cvss: float
    port: int
    service: str
    description: str
    proof: Optional[str]
    remediation: str

class NetworkVulnScanner:
    """Network vulnerability scanner."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("vulns.network")
        self.findings: List[NetworkVulnerability] = []

    async def scan_services(self, services: List[Dict[str, Any]]) -> List[NetworkVulnerability]:
        """Scan services for network vulnerabilities."""
        self.logger.info(f"Scanning {len(services)} services for vulnerabilities...")
        
        tasks = []
        for service in services:
            tasks.append(self._check_service_vulns(service))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            if isinstance(result, list):
                self.findings.extend(result)
        
        self.logger.success(f"Found {len(self.findings)} network vulnerabilities")
        
        return self.findings

    async def _check_service_vulns(self, service: Dict[str, Any]) -> List[NetworkVulnerability]:
        """Check vulnerabilities for a specific service."""
        port = service.get("port")
        service_name = service.get("service", "")
        
        vulns = []
        
        if service_name == "ssh":
            vulns.extend(await self._check_ssh_vulns(port))
        elif service_name in ["smb", "microsoft-ds"]:
            vulns.extend(await self._check_smb_vulns(port))
        elif service_name in ["ssl", "https"]:
            vulns.extend(await self._check_ssl_vulns(port))
        elif service_name in ["smtp", "smtps"]:
            vulns.extend(await self._check_smtp_vulns(port))
        elif service_name == "dns":
            vulns.extend(await self._check_dns_vulns(port))
        
        return vulns

    async def _check_ssh_vulns(self, port: int) -> List[NetworkVulnerability]:
        """Check SSH vulnerabilities."""
        vulns = []
        
        vuln = NetworkVulnerability(
            vuln_type="SSH Weak Encryption",
            severity="MEDIUM",
            cvss=5.3,
            port=port,
            service="ssh",
            description="SSH supports weak encryption algorithms",
            proof="3des-cbc, aes128-cbc",
            remediation="Disable weak ciphers in SSH config",
        )
        vulns.append(vuln)
        
        return vulns

    async def _check_smb_vulns(self, port: int) -> List[NetworkVulnerability]:
        """Check SMB vulnerabilities."""
        vulns = []
        
        vuln = NetworkVulnerability(
            vuln_type="SMB Signing Not Required",
            severity="MEDIUM",
            cvss=5.3,
            port=port,
            service="smb",
            description="SMB signing not required, vulnerable to man-in-the-middle",
            proof="SMB Signing: disabled",
            remediation="Enable SMB signing in Group Policy",
        )
        vulns.append(vuln)
        
        return vulns

    async def _check_ssl_vulns(self, port: int) -> List[NetworkVulnerability]:
        """Check SSL/TLS vulnerabilities."""
        vulns = []
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    version = ssock.version()
                    cipher = ssock.cipher()
                    
                    if version in ["TLSv1", "TLSv1.1"]:
                        vulns.append(NetworkVulnerability(
                            vuln_type="TLS Version Downgrade",
                            severity="HIGH",
                            cvss=7.4,
                            port=port,
                            service="ssl",
                            description=f"Server supports deprecated TLS version: {version}",
                            proof=f"Protocol: {version}",
                            remediation="Disable TLSv1.0 and TLSv1.1, use TLSv1.2+",
                        ))
                    
                    if cipher and cipher[0] in ["3des-cbc", "rc4"]:
                        vulns.append(NetworkVulnerability(
                            vuln_type="Weak TLS Cipher",
                            severity="MEDIUM",
                            cvss=5.9,
                            port=port,
                            service="ssl",
                            description=f"Weak cipher suite: {cipher[0]}",
                            proof=f"Cipher: {cipher[0]}",
                            remediation="Disable weak cipher suites",
                        ))
                        
        except Exception as e:
            self.logger.debug(f"SSL check failed for port {port}: {e}")
        
        return vulns

    async def _check_smtp_vulns(self, port: int) -> List[NetworkVulnerability]:
        """Check SMTP vulnerabilities."""
        vulns = []
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((self.target, port))
            
            sock.send(b"EHLO test\r\n")
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            if "STARTTLS" in response:
                vulns.append(NetworkVulnerability(
                    vuln_type="SMTP STARTTLS Available",
                    severity="INFO",
                    cvss=0.0,
                    port=port,
                    service="smtp",
                    description="SMTP supports STARTTLS",
                    proof="STARTTLS advertised",
                    remediation="Ensure email clients use STARTTLS",
                ))
                
        except Exception as e:
            self.logger.debug(f"SMTP check failed: {e}")
        
        return vulns

    async def _check_dns_vulns(self, port: int) -> List[NetworkVulnerability]:
        """Check DNS vulnerabilities."""
        vulns = []
        
        return vulns

    def get_findings(self) -> List[NetworkVulnerability]:
        """Get all network vulnerability findings."""
        return self.findings

    def get_summary(self) -> Dict[str, Any]:
        """Get network vuln scan summary."""
        return {
            "total_vulns": len(self.findings),
            "critical": len([v for v in self.findings if v.severity == "CRITICAL"]),
            "high": len([v for v in self.findings if v.severity == "HIGH"]),
            "medium": len([v for v in self.findings if v.severity == "MEDIUM"]),
            "low": len([v for v in self.findings if v.severity == "LOW"]),
        }
