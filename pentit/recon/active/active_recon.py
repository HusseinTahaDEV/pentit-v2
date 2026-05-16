"""Active Reconnaissance Module."""

from typing import Dict, Any, List, Optional
import asyncio
import socket
import ssl

from pentit.utils.logger import get_logger
from pentit.config import get_config

class ActiveRecon:
    """Performs active reconnaissance on a target."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("recon.active")
        self.results: Dict[str, Any] = {
            "target": target,
            "reverse_dns": {},
            "banner_grab": {},
            "ssl_info": {},
        }

    async def run(self) -> Dict[str, Any]:
        """Run active reconnaissance."""
        self.logger.info(f"Starting active reconnaissance on {self.target}")

        await asyncio.gather(
            self._reverse_dns(),
            self._banner_grab(),
            self._ssl_analysis(),
        )

        return self.results

    async def _reverse_dns(self):
        """Perform reverse DNS lookup."""
        self.logger.info("Performing reverse DNS lookup...")
        
        try:
            if self._is_ip(self.target):
                hostname, aliaslist, ipaddrlist = socket.gethostbyaddr(self.target)
                self.results["reverse_dns"] = {
                    "hostname": hostname,
                    "aliases": aliaslist,
                    "ip_addresses": ipaddrlist,
                }
        except socket.herror as e:
            self.logger.debug(f"Reverse DNS failed: {e}")
            self.results["reverse_dns"] = {"error": str(e)}

    async def _banner_grab(self):
        """Grab banners from services."""
        self.logger.info("Grabbing banners...")
        
        ports = [21, 22, 25, 80, 443, 3306, 8080]
        
        tasks = []
        for port in ports:
            tasks.append(self._grab_banner(port))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for port, banner in results:
            if banner:
                self.results["banner_grab"][port] = banner

    async def _grab_banner(self, port: int) -> tuple:
        """Grab banner from specific port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((self.target, port))
            
            if port == 443:
                context = ssl.create_default_context()
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    banner = ssock.version()
            else:
                banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            sock.close()
            return (port, banner)
        except Exception as e:
            return (port, None)

    async def _ssl_analysis(self):
        """Analyze SSL/TLS certificates."""
        self.logger.info("Analyzing SSL/TLS...")
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.target, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    self.results["ssl_info"] = {
                        "version": ssock.version(),
                        "cipher": cipher[0] if cipher else None,
                        "cert_subject": dict(x[0] for x in cert['subject']),
                        "cert_issuer": dict(x[0] for x in cert['issuer']),
                        "cert_expires": cert.get('notAfter'),
                    }
        except Exception as e:
            self.logger.debug(f"SSL analysis failed: {e}")
            self.results["ssl_info"] = {"error": str(e)}

    def _is_ip(self, target: str) -> bool:
        """Check if target is an IP address."""
        try:
            socket.inet_aton(target)
            return True
        except socket.error:
            return False

    def get_results(self) -> Dict[str, Any]:
        """Get reconnaissance results."""
        return self.results
