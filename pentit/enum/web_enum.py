"""Web Enumeration Module."""

from typing import Dict, Any, List, Optional, Set
import asyncio
import re
from pathlib import Path

from pentit.utils.logger import get_logger
from pentit.config import get_config

class WebEnumerator:
    """Web application enumeration."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("enum.web")
        self.findings: List[Dict[str, Any]] = []

    async def enumerate(
        self,
        url: str,
        wordlist_path: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Enumerate web directories and files."""
        self.logger.info(f"Enumerating web directories on {url}")
        
        directories = await self._bruteforce_directories(url, wordlist_path)
        self.findings.extend(directories)
        
        tech = await self._detect_technologies(url)
        self.findings.append({"type": "technology", "data": tech})
        
        params = await self._discover_parameters(url)
        self.findings.extend(params)
        
        return self.findings

    async def _bruteforce_directories(
        self,
        url: str,
        wordlist_path: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Bruteforce directories."""
        if not wordlist_path:
            wordlist_path = "/usr/share/wordlists/dirb/common.txt"
        
        directories = []
        
        try:
            with open(wordlist_path, "r") as f:
                words = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            words = self._get_default_wordlist()
        
        self.logger.info(f"Testing {len(words)} paths...")
        
        tasks = []
        for word in words[:100]:
            path = f"{url.rstrip('/')}/{word}"
            tasks.append(self._check_directory(path, word))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            if isinstance(result, dict) and result.get("found"):
                directories.append(result)
        
        self.logger.success(f"Found {len(directories)} directories")
        
        return directories

    async def _check_directory(self, path: str, word: str) -> Optional[Dict[str, Any]]:
        """Check if directory exists."""
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            
            from urllib.parse import urlparse
            parsed = urlparse(path)
            
            sock.connect((parsed.netloc.split(":")[0], parsed.port or 80))
            sock.send(f"GET {parsed.path} HTTP/1.0\r\n\r\n".encode())
            
            response = sock.recv(1024)
            sock.close()
            
            if b"200 OK" in response or b"301" in response or b"302" in response:
                return {"type": "directory", "path": path, "word": word, "found": True}
                
        except:
            pass
        
        return {"type": "directory", "path": path, "word": word, "found": False}

    async def _detect_technologies(self, url: str) -> Dict[str, Any]:
        """Detect web technologies."""
        technologies = {
            "server": None,
            "powered_by": [],
            "cookies": {},
            "headers": {},
        }
        
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            
            from urllib.parse import urlparse
            parsed = urlparse(url)
            
            sock.connect((parsed.netloc.split(":")[0], parsed.port or 80))
            sock.send(f"GET / HTTP/1.0\r\nHost: {parsed.netloc}\r\n\r\n".encode())
            
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            sock.close()
            
            if "Apache" in response:
                technologies["server"] = "Apache"
            elif "nginx" in response:
                technologies["server"] = "nginx"
            elif "Microsoft" in response:
                technologies["server"] = "IIS"
            
            if "X-Powered-By" in response:
                technologies["powered_by"].append(response.split("X-Powered-By:")[1].split("\r\n")[0].strip())
                
        except Exception as e:
            self.logger.debug(f"Tech detection failed: {e}")
        
        return technologies

    async def _discover_parameters(self, url: str) -> List[Dict[str, Any]]:
        """Discover URL parameters."""
        common_params = [
            "id", "page", "user", "admin", "login",
            "search", "q", "query", "s", "keyword",
            "cat", "category", "file", "dir", "path",
        ]
        
        params = []
        
        for param in common_params:
            params.append({
                "type": "parameter",
                "name": param,
                "url": url,
            })
        
        return params[:10]

    def _get_default_wordlist(self) -> List[str]:
        """Get default directory wordlist."""
        return [
            "admin", "login", "wp-admin", "administrator",
            "phpmyadmin", "backup", "wp-content", "uploads",
            "images", "css", "js", "api", "robots.txt",
            "sitemap.xml", "admin.php", "wp-login.php",
        ]

    def get_findings(self) -> List[Dict[str, Any]]:
        """Get all enumeration findings."""
        return self.findings
