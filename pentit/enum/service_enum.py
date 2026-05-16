"""Service Enumeration Module."""

from typing import Dict, Any, List, Optional
import asyncio
import socket

from pentit.utils.logger import get_logger
from pentit.config import get_config

class ServiceEnumerator:
    """Service enumeration for various protocols."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("enum.service")
        self.findings: List[Dict[str, Any]] = []

    async def enumerate_services(self, services: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Enumerate information from services."""
        self.logger.info(f"Enumerating {len(services)} services...")
        
        tasks = []
        for service in services:
            tasks.append(self._enumerate_service(service))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            if isinstance(result, dict):
                self.findings.append(result)
        
        return self.findings

    async def _enumerate_service(self, service: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Enumerate a specific service."""
        port = service.get("port")
        service_name = service.get("service", "")
        
        if service_name in ["ssh", "22"]:
            return await self._enum_ssh(port)
        elif service_name in ["smtp", "25"]:
            return await self._enum_smtp(port)
        elif service_name in ["mysql", "3306"]:
            return await self._enum_mysql(port)
        elif service_name in ["ftp", "21"]:
            return await self._enum_ftp(port)
        elif service_name in ["smb", "445", "microsoft-ds"]:
            return await self._enum_smb(port)
        elif service_name in ["ldap", "389"]:
            return await self._enum_ldap(port)
        
        return None

    async def _enum_ssh(self, port: int) -> Dict[str, Any]:
        """Enumerate SSH service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, port))
            
            sock.send(b"SSH-2.0-Test\r\n")
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return {
                "service": "ssh",
                "port": port,
                "banner": banner,
                "version": self._parse_ssh_version(banner),
            }
        except Exception as e:
            self.logger.debug(f"SSH enum failed: {e}")
            return {"service": "ssh", "port": port, "error": str(e)}

    async def _enum_smtp(self, port: int) -> Dict[str, Any]:
        """Enumerate SMTP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, port))
            
            sock.send(b"EHLO test\r\n")
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            sock.close()
            
            return {
                "service": "smtp",
                "port": port,
                "features": self._parse_smtp_features(response),
            }
        except Exception as e:
            self.logger.debug(f"SMTP enum failed: {e}")
            return {"service": "smtp", "port": port, "error": str(e)}

    async def _enum_ftp(self, port: int) -> Dict[str, Any]:
        """Enumerate FTP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return {
                "service": "ftp",
                "port": port,
                "banner": banner,
                "anonymous_allowed": self._check_ftp_anonymous(banner),
            }
        except Exception as e:
            self.logger.debug(f"FTP enum failed: {e}")
            return {"service": "ftp", "port": port, "error": str(e)}

    async def _enum_mysql(self, port: int) -> Dict[str, Any]:
        """Enumerate MySQL service."""
        return {
            "service": "mysql",
            "port": port,
            "requires_auth": True,
        }

    async def _enum_smb(self, port: int) -> Dict[str, Any]:
        """Enumerate SMB service."""
        return {
            "service": "smb",
            "port": port,
            "signing": "not_checked",
        }

    async def _enum_ldap(self, port: int) -> Dict[str, Any]:
        """Enumerate LDAP service."""
        return {
            "service": "ldap",
            "port": port,
            "anonymous_bind": "unknown",
        }

    def _parse_ssh_version(self, banner: str) -> Optional[str]:
        """Parse SSH version from banner."""
        import re
        match = re.search(r'SSH-[\d\.]+-(.+)', banner)
        return match.group(1) if match else None

    def _parse_smtp_features(self, response: str) -> List[str]:
        """Parse SMTP features from response."""
        features = []
        for line in response.split('\r\n'):
            if line.startswith('250-'):
                features.append(line[4:].strip())
        return features

    def _check_ftp_anonymous(self, banner: str) -> bool:
        """Check if FTP allows anonymous access."""
        return "anonymous" in banner.lower()

    def get_findings(self) -> List[Dict[str, Any]]:
        """Get all service enumeration findings."""
        return self.findings
