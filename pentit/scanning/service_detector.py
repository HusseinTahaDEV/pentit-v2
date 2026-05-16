"""Service Detection Module."""

from typing import Dict, Any, List, Optional
import asyncio
import socket
import ssl
from dataclasses import dataclass

from pentit.utils.logger import get_logger
from pentit.config import get_config

@dataclass
class ServiceInfo:
    """Information about a detected service."""
    port: int
    protocol: str
    service: str
    version: Optional[str] = None
    banner: Optional[str] = None
    tls_enabled: bool = False
    certificates: Optional[Dict[str, Any]] = None

class ServiceDetector:
    """Detects services and their versions."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("scanner.service")
        self.detected_services: List[ServiceInfo] = []

    async def detect_services(self, ports: List[int]) -> List[ServiceInfo]:
        """Detect services on specified ports."""
        self.logger.info(f"Detecting services on {len(ports)} ports...")
        
        tasks = []
        for port in ports:
            tasks.append(self._detect_service(port, "tcp"))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        self.detected_services = [r for r in results if isinstance(r, ServiceInfo)]
        
        self.logger.success(f"Detected {len(self.detected_services)} services")
        
        return self.detected_services

    async def _detect_service(self, port: int, protocol: str) -> Optional[ServiceInfo]:
        """Detect service on a single port."""
        banner = await self._grab_banner(port)
        
        if not banner:
            return None
        
        service, version = self._identify_service_and_version(port, banner)
        
        service_info = ServiceInfo(
            port=port,
            protocol=protocol,
            service=service,
            version=version,
            banner=banner[:200] if banner else None,
        )
        
        if port == 443 or port == 8443:
            service_info.tls_enabled = True
            service_info.certificates = await self._get_ssl_info(port)
        
        return service_info

    async def _grab_banner(self, port: int, timeout: float = 5.0) -> Optional[str]:
        """Grab service banner."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((self.target, port))
            
            if port == 443 or port == 8443:
                try:
                    context = ssl.create_default_context()
                    with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                        return ssock.version()
                except:
                    pass
            
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            except:
                pass
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            if banner:
                self.logger.debug(f"Port {port}: {banner[:50]}...")
            
            return banner
            
        except Exception as e:
            self.logger.debug(f"Failed to grab banner from port {port}: {e}")
            return None

    async def _get_ssl_info(self, port: int) -> Optional[Dict[str, Any]]:
        """Get SSL certificate information."""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert(binary_form=True)
                    cipher = ssock.cipher()
                    
                    return {
                        "cipher": cipher[0] if cipher else None,
                        "protocol": ssock.version(),
                    }
        except Exception as e:
            self.logger.debug(f"SSL info failed for port {port}: {e}")
            return None

    def _identify_service_and_version(self, port: int, banner: str) -> tuple:
        """Identify service and version from banner."""
        service = self._get_service_name(port)
        version = self._extract_version(banner)
        return service, version

    def _get_service_name(self, port: int) -> str:
        """Get service name from port."""
        common_services = {
            20: "ftp-data",
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            67: "dhcp",
            68: "dhcp",
            69: "tftp",
            80: "http",
            110: "pop3",
            119: "nntp",
            123: "ntp",
            135: "msrpc",
            137: "netbios-ns",
            138: "netbios-dgm",
            139: "netbios-ssn",
            143: "imap",
            161: "snmp",
            162: "snmptrap",
            389: "ldap",
            443: "https",
            445: "microsoft-ds",
            465: "smtps",
            514: "syslog",
            515: "printer",
            543: "klogin",
            544: "kshell",
            548: "afp",
            554: "rtsp",
            587: "submission",
            631: "ipp",
            636: "ldaps",
            873: "rsync",
            990: "ftps",
            993: "imaps",
            995: "pop3s",
            1080: "socks",
            1433: "mssql",
            1434: "mssql-m",
            1521: "oracle",
            1723: "pptp",
            2049: "nfs",
            2082: "cpanel",
            2083: "cpanel-ssl",
            2181: "zookeeper",
            3000: "grafana",
            3306: "mysql",
            3389: "rdp",
            4369: "epmd",
            5432: "postgresql",
            5672: "amqp",
            5900: "vnc",
            5984: "couchdb",
            6379: "redis",
            6443: "kubernetes-api",
            8000: "http-alt",
            8080: "http-proxy",
            8443: "https-alt",
            8888: "http-alt",
            9000: "cslistener",
            9090: "prometheus",
            9200: "elasticsearch",
            9300: "elasticsearch",
            11211: "memcached",
            27017: "mongodb",
            27018: "mongodb",
            50000: "db2",
        }
        return common_services.get(port, "unknown")

    def _extract_version(self, banner: str) -> Optional[str]:
        """Extract version string from banner."""
        import re
        
        version_patterns = [
            r'SSH-[\d\.]+-OpenSSH[_-]([^\s]+)',
            r'Apache/([^\s]+)',
            r'nginx/([^\s]+)',
            r'MySQL ([^\s]+)',
            r'PostgreSQL ([^\s]+)',
            r'Redis ([^\s]+)',
            r'MongoDB ([^\s]+)',
            r'Python/([^\s]+)',
            r'Node\.js/([^\s]+)',
            r'OpenSSL/([^\s]+)',
        ]
        
        for pattern in version_patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None

    def get_services(self) -> List[ServiceInfo]:
        """Get detected services."""
        return self.detected_services

    def get_services_summary(self) -> Dict[str, Any]:
        """Get services summary."""
        return {
            "target": self.target,
            "total_services": len(self.detected_services),
            "services": [
                {
                    "port": s.port,
                    "service": s.service,
                    "version": s.version,
                    "tls": s.tls_enabled,
                }
                for s in self.detected_services
            ],
        }
