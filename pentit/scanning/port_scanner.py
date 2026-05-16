"""Port Scanner Module - Uses real Kali tools (nmap)."""

from typing import Dict, Any, List, Optional, Set
import asyncio
import socket
from dataclasses import dataclass, field
from datetime import datetime

from pentit.utils.logger import get_logger
from pentit.config import get_config

try:
    from pentit.tools import NmapRunner, get_tool_runner
    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False


@dataclass
class Port:
    """Represents a scanned port."""
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    version: Optional[str] = None


@dataclass
class NmapScanResult:
    """Result from nmap scan."""
    target: str
    ports: List[Port] = field(default_factory=list)
    services: Dict[str, Any] = field(default_factory=dict)
    os: Optional[str] = None
    scripts: List[Dict[str, str]] = field(default_factory=list)
    raw_output: str = ""


class PortScanner:
    """Network port scanner - Uses real nmap on Kali Linux."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("scanner.port")
        self.open_ports: List[Port] = []
        self.closed_ports: Set[int] = set()
        self.nmap_runner: Optional[NmapRunner] = None
        self.use_nmap = HAS_NMAP

        if self.use_nmap:
            try:
                tool_runner = get_tool_runner()
                self.nmap_runner = NmapRunner(tool_runner)
                if not tool_runner.check_tool_installed("nmap"):
                    self.logger.warning("nmap not found, falling back to socket scanning")
                    self.use_nmap = False
            except Exception as e:
                self.logger.warning(f"Failed to initialize nmap runner: {e}, using socket scanning")
                self.use_nmap = False

    async def scan_ports(
        self,
        ports: Optional[str] = None,
        protocol: str = "tcp",
        timeout: float = 2.0,
    ) -> List[Port]:
        """Scan ports on target using nmap if available, otherwise socket scan."""
        if self.use_nmap and self.nmap_runner:
            return await self._nmap_scan(ports)
        
        port_list = self._parse_ports(ports)
        
        self.logger.info(f"Scanning {len(port_list)} ports on {self.target} (socket mode)")
        
        tasks = []
        for port in port_list:
            tasks.append(self._scan_port(port, protocol, timeout))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        self.open_ports = [r for r in results if isinstance(r, Port) and r.state == "open"]
        
        self.logger.success(f"Found {len(self.open_ports)} open ports")
        
        return self.open_ports

    async def _nmap_scan(self, ports: Optional[str] = None) -> List[Port]:
        """Scan using real nmap."""
        self.logger.info(f"Scanning {self.target} with nmap")
        
        try:
            loop = asyncio.get_event_loop()
            result = await self.nmap_runner.scan(self.target, ports=ports)
            
            if "error" in result:
                self.logger.error(f"Nmap scan failed: {result['error']}, falling back to socket")
                return await self._fallback_socket_scan(ports)
            
            self.open_ports = []
            for port_data in result.get("ports", []):
                if port_data.get("state") == "open":
                    port = Port(
                        port=int(port_data.get("id", 0)),
                        protocol=port_data.get("protocol", "tcp"),
                        state="open",
                        service=port_data.get("service"),
                        version=port_data.get("version", "")
                    )
                    self.open_ports.append(port)
            
            self.logger.success(f"Found {len(self.open_ports)} open ports (nmap)")
            return self.open_ports
            
        except Exception as e:
            self.logger.error(f"Nmap scan error: {e}, falling back to socket")
            return await self._fallback_socket_scan(ports)

    async def _fallback_socket_scan(self, ports: Optional[str] = None) -> List[Port]:
        """Fallback to socket scanning if nmap fails."""
        port_list = self._parse_ports(ports)
        
        self.logger.info(f"Scanning {len(port_list)} ports on {self.target} (fallback mode)")
        
        tasks = []
        for port in port_list:
            tasks.append(self._scan_port(port, "tcp", 1.0))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        self.open_ports = [r for r in results if isinstance(r, Port) and r.state == "open"]
        
        self.logger.success(f"Found {len(self.open_ports)} open ports")
        
        return self.open_ports

    async def _scan_port(self, port: int, protocol: str, timeout: float) -> Optional[Port]:
        """Scan a single port."""
        if protocol == "tcp":
            return await self._scan_tcp(port, timeout)
        else:
            return None

    async def _scan_tcp(self, port: int, timeout: float) -> Optional[Port]:
        """Scan a TCP port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            
            result = sock.connect_ex((self.target, port))
            sock.close()
            
            if result == 0:
                service = self._identify_service(port)
                self.logger.debug(f"Port {port}/tcp is open (service: {service})")
                return Port(port=port, protocol="tcp", state="open", service=service)
            else:
                self.closed_ports.add(port)
                return Port(port=port, protocol="tcp", state="closed")
                
        except socket.timeout:
            self.closed_ports.add(port)
            return Port(port=port, protocol="tcp", state="filtered")
        except Exception as e:
            self.logger.debug(f"Error scanning port {port}: {e}")
            return Port(port=port, protocol="tcp", state="error")

    async def scan_common_ports(self) -> List[Port]:
        """Scan common ports using nmap if available."""
        if self.use_nmap and self.nmap_runner:
            self.logger.info("Running comprehensive nmap scan on common ports")
            try:
                loop = asyncio.get_event_loop()
                result = await self.nmap_runner.scan(self.target, ports="21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443", flags="-sV -sC -T4")
                
                if "error" not in result:
                    self.open_ports = []
                    for port_data in result.get("ports", []):
                        if port_data.get("state") == "open":
                            port = Port(
                                port=int(port_data.get("id", 0)),
                                protocol=port_data.get("protocol", "tcp"),
                                state="open",
                                service=port_data.get("service"),
                                version=port_data.get("version", "")
                            )
                            self.open_ports.append(port)
                    self.logger.success(f"Found {len(self.open_ports)} open ports (nmap)")
                    return self.open_ports
            except Exception as e:
                self.logger.warning(f"Nmap common ports scan failed: {e}")
        
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
            993, 995, 1723, 3306, 3389, 5900, 8080, 8443
        ]
        return await self.scan_ports(",".join(map(str, common_ports)))

    async def scan_top_ports(self, top_n: int = 100) -> List[Port]:
        """Scan top N ports."""
        top_ports = [
            7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106,
            110, 111, 113, 119, 135, 139, 143, 144, 179, 199, 389, 427,
            443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587,
            631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
            1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
            2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
            5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
            6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888,
            9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156
        ]
        
        return await self.scan_ports(",".join(map(str, top_ports[:top_n])))

    async def scan_range(self, start_port: int, end_port: int) -> List[Port]:
        """Scan a range of ports."""
        ports = ",".join(str(p) for p in range(start_port, end_port + 1))
        return await self.scan_ports(ports)

    def _parse_ports(self, ports: Optional[str]) -> List[int]:
        """Parse port string into list of ports."""
        if not ports:
            return [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 3306, 3389, 5900, 8080, 8443]
        
        port_list = []
        for part in ports.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-")
                port_list.extend(range(int(start), int(end) + 1))
            else:
                port_list.append(int(part))
        
        return sorted(set(port_list))

    def _identify_service(self, port: int) -> str:
        """Identify common service by port."""
        services = {
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            80: "http",
            110: "pop3",
            111: "rpcbind",
            135: "msrpc",
            139: "netbios",
            143: "imap",
            443: "https",
            445: "microsoft-ds",
            993: "imaps",
            995: "pop3s",
            1433: "mssql",
            1521: "oracle",
            1723: "pptp",
            3306: "mysql",
            3389: "rdp",
            5432: "postgresql",
            5900: "vnc",
            6379: "redis",
            8080: "http-proxy",
            8443: "https-alt",
        }
        return services.get(port, "unknown")

    def get_open_ports(self) -> List[Port]:
        """Get list of open ports."""
        return self.open_ports

    def get_scan_summary(self) -> Dict[str, Any]:
        """Get scan summary."""
        return {
            "target": self.target,
            "total_scanned": len(self.open_ports) + len(self.closed_ports),
            "open_ports": len(self.open_ports),
            "closed_ports": len(self.closed_ports),
            "open_port_details": [
                {"port": p.port, "protocol": p.protocol, "service": p.service}
                for p in self.open_ports
            ],
        }
