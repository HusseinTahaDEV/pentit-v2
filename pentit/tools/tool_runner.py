"""Tool Runner - Generic shell command executor for Kali Linux tools."""

import subprocess
import asyncio
import shlex
import os
import xml.etree.ElementTree as ET
from typing import Dict, Any, Optional, List
from pathlib import Path
from dataclasses import dataclass
from datetime import datetime

from pentit.utils.logger import get_logger


@dataclass
class ToolResult:
    """Result of a tool execution."""
    tool_name: str
    command: str
    return_code: int
    stdout: str
    stderr: str
    duration: float
    success: bool
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool_name,
            "command": self.command,
            "return_code": self.return_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration": self.duration,
            "success": self.success,
            "error": self.error,
        }


class ToolRunner:
    """Executes Kali Linux tools and returns structured results."""

    def __init__(self, timeout: int = 300, work_dir: Optional[Path] = None):
        self.timeout = timeout
        self.work_dir = work_dir or Path.home() / ".pentit" / "tools"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.logger = get_logger("tool_runner")

    async def run(self, tool_name: str, command: str, parse_xml: bool = False) -> ToolResult:
        """Run a tool command asynchronously."""
        self.logger.info(f"Running {tool_name}: {command}")
        
        start_time = datetime.now()
        
        try:
            process = await asyncio.create_subprocess_shell(
                command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(self.work_dir)
            )
            
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self.timeout
            )
            
            duration = (datetime.now() - start_time).total_seconds()
            
            stdout_str = stdout.decode('utf-8', errors='ignore') if stdout else ""
            stderr_str = stderr.decode('utf-8', errors='ignore') if stderr else ""
            
            success = process.returncode == 0
            
            if success:
                self.logger.info(f"{tool_name} completed successfully in {duration:.2f}s")
            else:
                self.logger.warning(f"{tool_name} failed with code {process.returncode}")
            
            return ToolResult(
                tool_name=tool_name,
                command=command,
                return_code=process.returncode,
                stdout=stdout_str,
                stderr=stderr_str,
                duration=duration,
                success=success
            )
            
        except asyncio.TimeoutError:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"{tool_name} timed out after {duration:.2f}s")
            return ToolResult(
                tool_name=tool_name,
                command=command,
                return_code=-1,
                stdout="",
                stderr=f"Command timed out after {self.timeout}s",
                duration=duration,
                success=False,
                error="Timeout"
            )
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"{tool_name} failed: {e}")
            return ToolResult(
                tool_name=tool_name,
                command=command,
                return_code=-1,
                stdout="",
                stderr=str(e),
                duration=duration,
                success=False,
                error=str(e)
            )

    def run_sync(self, tool_name: str, command: str) -> ToolResult:
        """Run a tool command synchronously."""
        self.logger.info(f"Running {tool_name}: {command}")
        
        start_time = datetime.now()
        
        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                timeout=self.timeout,
                cwd=str(self.work_dir)
            )
            
            duration = (datetime.now() - start_time).total_seconds()
            
            return ToolResult(
                tool_name=tool_name,
                command=command,
                return_code=result.returncode,
                stdout=result.stdout.decode('utf-8', errors='ignore') if result.stdout else "",
                stderr=result.stderr.decode('utf-8', errors='ignore') if result.stderr else "",
                duration=duration,
                success=result.returncode == 0
            )
            
        except subprocess.TimeoutExpired:
            duration = (datetime.now() - start_time).total_seconds()
            return ToolResult(
                tool_name=tool_name,
                command=command,
                return_code=-1,
                stdout="",
                stderr=f"Command timed out after {self.timeout}s",
                duration=duration,
                success=False,
                error="Timeout"
            )
        except Exception as e:
            duration = (datetime.now() - start_time).total_seconds()
            return ToolResult(
                tool_name=tool_name,
                command=command,
                return_code=-1,
                stdout="",
                stderr=str(e),
                duration=duration,
                success=False,
                error=str(e)
            )

    def check_tool_installed(self, tool_name: str) -> bool:
        """Check if a tool is installed."""
        result = self.run_sync("which", f"which {tool_name}")
        return result.return_code == 0

    def get_tool_path(self, tool_name: str) -> Optional[str]:
        """Get the full path of a tool."""
        result = self.run_sync("which", f"which {tool_name}")
        if result.success:
            return result.stdout.strip()
        return None


class NmapRunner:
    """Nmap scanner wrapper."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("nmap")

    async def scan(self, target: str, ports: str = None, flags: str = "-sV -sC -T4") -> Dict[str, Any]:
        """Run nmap scan and return structured results."""
        output_file = self.runner.work_dir / f"nmap_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xml"
        
        cmd_parts = ["nmap"]
        if ports:
            cmd_parts.extend(["-p", ports])
        cmd_parts.extend(shlex.split(flags))
        cmd_parts.extend(["-oX", str(output_file), target])
        
        command = " ".join(cmd_parts)
        result = await self.runner.run("nmap", command)
        
        if result.success and output_file.exists():
            return self._parse_nmap_xml(output_file)
        else:
            self.logger.error(f"Nmap scan failed: {result.error}")
            return {"error": result.error, "raw_output": result.stdout + result.stderr}

    def _parse_nmap_xml(self, xml_file: Path) -> Dict[str, Any]:
        """Parse nmap XML output."""
        try:
            tree = ET.parse(xml_file)
            root = tree.getroot()
            
            scan_result = {
                "target": root.get("args", ""),
                "start_time": root.get("start", ""),
                "version": root.get("version", ""),
                "ports": [],
                "services": {},
                "os": None,
                "host_script_results": []
            }
            
            for host in root.findall("host"):
                for port in host.findall("ports/port"):
                    port_data = {
                        "id": port.get("portid"),
                        "protocol": port.get("protocol"),
                        "state": port.find("state").get("state") if port.find("state") is not None else None,
                        "service": None,
                        "version": None,
                        "scripts": []
                    }
                    
                    service = port.find("service")
                    if service is not None:
                        port_data["service"] = service.get("name")
                        port_data["version"] = service.get("version", "")
                    
                    for script in port.findall("script"):
                        port_data["scripts"].append({
                            "id": script.get("id"),
                            "output": script.get("output", "")
                        })
                    
                    scan_result["ports"].append(port_data)
                    
                    if port_data["service"]:
                        scan_result["services"][port_data["id"]] = {
                            "name": port_data["service"],
                            "version": port_data.get("version", "")
                        }
                
                os_elem = host.find("os")
                if os_elem is not None:
                    osmatch = os_elem.find("osmatch")
                    if osmatch is not None:
                        scan_result["os"] = osmatch.get("name", "")
                
                for script in host.findall("hostscript/script"):
                    scan_result["host_script_results"].append({
                        "id": script.get("id"),
                        "output": script.get("output", "")
                    })
            
            return scan_result
            
        except Exception as e:
            self.logger.error(f"Failed to parse nmap XML: {e}")
            return {"error": str(e)}

    async def vuln_scan(self, target: str) -> Dict[str, Any]:
        """Run vulnerability scan with nmap."""
        return await self.scan(target, flags="--script=vuln -sV")


class GobusterRunner:
    """Gobuster directory enumerator wrapper."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("gobuster")
        self.wordlists = {
            "common": "/usr/share/wordlists/dirb/common.txt",
            "medium": "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
            "big": "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
            "subdomains": "/usr/share/wordlists/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
        }

    async def scan(self, target_url: str, wordlist: str = "common", mode: str = "dir") -> Dict[str, Any]:
        """Run gobuster scan."""
        wordlist_path = self.wordlists.get(wordlist, wordlist)
        
        if not Path(wordlist_path).exists():
            self.logger.warning(f"Wordlist not found: {wordlist_path}, using common.txt")
            wordlist_path = self.wordlists["common"]
        
        output_file = self.runner.work_dir / f"gobuster_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        command = f"gobuster {mode} -u {target_url} -w {wordlist_path} -o {output_file} -q"
        result = await self.runner.run("gobuster", command)
        
        if result.success and output_file.exists():
            return self._parse_gobuster_output(output_file, target_url)
        else:
            return {"error": result.error or result.stderr, "found": []}

    def _parse_gobuster_output(self, output_file: Path, target_url: str) -> Dict[str, Any]:
        """Parse gobuster output file."""
        found = []
        
        try:
            with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("/"):
                        parts = line.split()
                        if len(parts) >= 2:
                            found.append({
                                "path": parts[0],
                                "status_code": parts[1] if parts[1].isdigit() else "200"
                            })
        except Exception as e:
            self.logger.error(f"Failed to parse gobuster output: {e}")
        
        return {"target": target_url, "found": found, "count": len(found)}


class NiktoRunner:
    """Nikto web vulnerability scanner wrapper."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("nikto")

    async def scan(self, target_url: str, output_format: str = "txt") -> Dict[str, Any]:
        """Run nikto scan."""
        output_file = self.runner.work_dir / f"nikto_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{output_format}"
        
        command = f"nikto -h {target_url} -o {output_file} -Format {output_format}"
        result = await self.runner.run("nikto", command)
        
        if result.success and output_file.exists():
            return self._parse_nikto_output(output_file, output_format)
        else:
            self.logger.warning(f"Nikto may have issues: {result.stderr}")
            return {"error": result.error, "vulnerabilities": []}

    def _parse_nikto_output(self, output_file: Path, format: str) -> Dict[str, Any]:
        """Parse nikto output."""
        vulns = []
        
        try:
            with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    if "+ " in line and ("vulnerability" in line.lower() or "issue" in line.lower() or "found" in line.lower()):
                        vulns.append(line.strip())
        except Exception as e:
            self.logger.error(f"Failed to parse nikto output: {e}")
        
        return {"vulnerabilities": vulns, "count": len(vulns)}


class DNSReconRunner:
    """DNSRecon wrapper."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("dnsrecon")

    async def scan(self, target: str, record_type: str = "A") -> Dict[str, Any]:
        """Run DNSRecon scan."""
        command = f"dnsrecon -d {target} -t {record_type} -j {self.runner.work_dir / 'dnsrecon.json'}"
        result = await self.runner.run("dnsrecon", command)
        
        json_file = self.runner.work_dir / "dnsrecon.json"
        if result.success and json_file.exists():
            import json
            with open(json_file, 'r') as f:
                return {"records": json.load(f)}
        
        return {"error": result.error, "records": []}


class Enum4LinuxRunner:
    """Enum4linux wrapper for SMB enumeration."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("enum4linux")

    async def scan(self, target: str) -> Dict[str, Any]:
        """Run enum4linux scan."""
        output_file = self.runner.work_dir / f"enum4linux_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        command = f"enum4linux -a {target} > {output_file} 2>&1"
        result = await self.runner.run("enum4linux", command)
        
        if output_file.exists():
            with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            return self._parse_enum4linux_output(content)
        
        return {"error": result.error, "shares": [], "users": []}

    def _parse_enum4linux_output(self, content: str) -> Dict[str, Any]:
        """Parse enum4linux output."""
        shares = []
        users = []
        
        for line in content.split('\n'):
            if 'Share Name:' in line:
                shares.append(line.strip())
            if 'user:' in line.lower():
                users.append(line.strip())
        
        return {"shares": shares, "users": users, "raw": content[:5000]}


class TheHarvesterRunner:
    """theHarvester OSINT wrapper."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("theHarvester")

    async def scan(self, target: str, source: str = "all") -> Dict[str, Any]:
        """Run theHarvester scan."""
        output_file = self.runner.work_dir / f"theHarvester_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        command = f"theHarvester -d {target} -b {source} -j -f {output_file}"
        result = await self.runner.run("theHarvester", command)
        
        if output_file.exists():
            import json
            with open(output_file, 'r') as f:
                data = json.load(f)
            return {
                "emails": data.get("emails", []),
                "hosts": data.get("hosts", []),
                "ips": data.get("ips", []),
                "hosts": data.get("hosts", [])
            }
        
        return {"error": result.error, "emails": [], "hosts": []}


class SearchSploitRunner:
    """SearchSploit (exploitdb) wrapper."""

    def __init__(self, tool_runner: ToolRunner):
        self.runner = tool_runner
        self.logger = get_logger("searchsploit")

    def search(self, term: str) -> Dict[str, Any]:
        """Search for exploits."""
        command = f"searchsploit --json {term}"
        result = self.runner.run_sync("searchsploit", command)
        
        if result.success:
            try:
                import json
                return json.loads(result.stdout)
            except:
                return {"exploits": result.stdout.split('\n')}
        
        return {"error": result.error, "exploits": []}

    def exploit_path(self, edb_id: str) -> Optional[str]:
        """Get full path to exploit."""
        command = f"searchsploit -p {edb_id}"
        result = self.runner.run_sync("searchsploit", command)
        
        if result.success:
            for line in result.stdout.split('\n'):
                if '/exploits/' in line:
                    return line.strip()
        
        return None


def get_tool_runner() -> ToolRunner:
    """Get default tool runner instance."""
    return ToolRunner()


def get_nmap_runner() -> NmapRunner:
    """Get nmap runner instance."""
    return NmapRunner(get_tool_runner())


def get_gobuster_runner() -> GobusterRunner:
    """Get gobuster runner instance."""
    return GobusterRunner(get_tool_runner())
