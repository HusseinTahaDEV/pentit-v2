"""Passive Reconnaissance Module."""

from typing import Dict, Any, List, Optional, Set
import asyncio
import socket
import dns.resolver
import whois
from datetime import datetime
from pathlib import Path

from pentit.utils.logger import get_logger
from pentit.config import get_config

class PassiveRecon:
    """Performs passive reconnaissance on a target."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("recon.passive")
        self.results: Dict[str, Any] = {
            "target": target,
            "subdomains": [],
            "dns_records": {},
            "whois": {},
            "osint": {},
            "certificates": [],
        }

    async def run(self) -> Dict[str, Any]:
        """Run passive reconnaissance."""
        self.logger.info(f"Starting passive reconnaissance on {self.target}")

        await asyncio.gather(
            self._enum_subdomains(),
            self._get_dns_records(),
            self._get_whois(),
            self._search_osint(),
        )

        return self.results

    async def _enum_subdomains(self):
        """Enumerate subdomains using wordlist and OSINT."""
        self.logger.info("Enumerating subdomains...")
        
        subdomains: Set[str] = set()
        
        wordlist_path = Path(self.config.recon.subdomain_wordlist)
        if wordlist_path.exists():
            with open(wordlist_path, "r") as f:
                wordlist = [line.strip() for line in f if line.strip()]
            
            tasks = []
            for word in wordlist[:100]:
                subdomain = f"{word}.{self.target}"
                tasks.append(self._check_subdomain(subdomain))
            
            results = await asyncio.gather(*tasks, return_exceptions=True)
            subdomains.update(r for r in results if r)
        else:
            self.logger.warning(f"Wordlist not found: {wordlist_path}")
        
        self.results["subdomains"] = list(subdomains)

    async def _check_subdomain(self, subdomain: str) -> Optional[str]:
        """Check if a subdomain exists."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.nameservers = [self.config.recon.dns_server]
            
            answers = resolver.resolve(subdomain, "A")
            if answers:
                self.logger.debug(f"Found subdomain: {subdomain}")
                return subdomain
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            pass
        except Exception as e:
            self.logger.debug(f"Error checking {subdomain}: {e}")
        
        return None

    async def _get_dns_records(self):
        """Get DNS records for the target."""
        self.logger.info("Fetching DNS records...")
        
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
        
        for record_type in record_types:
            try:
                resolver = dns.resolver.Resolver()
                resolver.timeout = 5
                resolver.nameservers = [self.config.recon.dns_server]
                
                answers = resolver.resolve(self.target, record_type)
                self.results["dns_records"][record_type] = [
                    str(rdata) for rdata in answers
                ]
            except dns.resolver.NoAnswer:
                self.results["dns_records"][record_type] = []
            except Exception as e:
                self.logger.debug(f"DNS {record_type} lookup failed: {e}")
                self.results["dns_records"][record_type] = []

    async def _get_whois(self):
        """Get WHOIS information."""
        self.logger.info("Fetching WHOIS information...")
        
        try:
            w = whois.whois(self.target)
            
            if w:
                self.results["whois"] = {
                    "registrar": w.registrar,
                    "creation_date": str(w.creation_date) if w.creation_date else None,
                    "expiration_date": str(w.expiration_date) if w.expiration_date else None,
                    "name_servers": w.name_servers,
                    "status": w.status,
                    "emails": w.emails,
                }
        except Exception as e:
            self.logger.warning(f"WHOIS lookup failed: {e}")
            self.results["whois"] = {}

    async def _search_osint(self):
        """Search for OSINT data."""
        self.logger.info("Collecting OSINT data...")
        
        self.results["osint"] = {
            "shodan": await self._search_shodan(),
            "virustotal": await self._search_virustotal(),
        }

    async def _search_shodan(self) -> Dict[str, Any]:
        """Search Shodan for the target."""
        api_key = self.config.recon.shodan_api_key
        if not api_key:
            return {"available": False}
        
        return {"available": True, "data": []}

    async def _search_virustotal(self) -> Dict[str, Any]:
        """Search VirusTotal for the target."""
        return {"available": False}

    def get_results(self) -> Dict[str, Any]:
        """Get reconnaissance results."""
        return self.results
