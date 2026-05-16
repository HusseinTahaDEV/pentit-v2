"""Subdomain enumeration module."""

from typing import List, Set, Optional
import asyncio
import dns.resolver
import socket

from pentit.utils.logger import get_logger
from pentit.config import get_config

class SubdomainEnumerator:
    """Enumerates subdomains for a target domain."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("recon.subdomain")
        self.found_subdomains: Set[str] = set()

    async def enumerate(self, wordlist_path: Optional[str] = None) -> List[str]:
        """Enumerate subdomains using wordlist."""
        wordlist_path = wordlist_path or self.config.recon.subdomain_wordlist
        
        try:
            with open(wordlist_path, "r") as f:
                wordlist = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            self.logger.error(f"Wordlist not found: {wordlist_path}")
            wordlist = self._get_default_wordlist()
        
        self.logger.info(f"Testing {len(wordlist)} subdomains...")
        
        tasks = []
        for word in wordlist:
            subdomain = f"{word}.{self.target}"
            tasks.append(self._check_subdomain(subdomain))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        self.found_subdomains.update(r for r in results if r and isinstance(r, str))
        
        self.logger.info(f"Found {len(self.found_subdomains)} subdomains")
        
        return list(self.found_subdomains)

    async def _check_subdomain(self, subdomain: str) -> Optional[str]:
        """Check if subdomain exists."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.nameservers = [self.config.recon.dns_server]
            
            answers = resolver.resolve(subdomain, "A")
            if answers:
                ips = [str(rdata) for rdata in answers]
                self.logger.success(f"Found: {subdomain} -> {', '.join(ips)}")
                return subdomain
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.Timeout):
            pass
        except Exception as e:
            self.logger.debug(f"Error checking {subdomain}: {e}")
        
        return None

    def _get_default_wordlist(self) -> List[str]:
        """Get default subdomain wordlist."""
        return [
            "www", "mail", "ftp", "localhost", "webmail", "smtp",
            "pop", "ns1", "webdisk", "ns2", "cpanel", "whm",
            "autodiscover", "autoconfig", "m", "imap", "test",
            "ns", "blog", "pop3", "dev", "www2", "admin",
            "forum", "news", "vpn", "ns3", "mail2", "new",
            "mysql", "old", "lists", "support", "mobile", "mx",
            "static", "docs", "beta", "shop", "sql", "secure",
        ]

    def enumerate_with_bruteforce(self) -> List[str]:
        """Enumerate with additional techniques."""
        return []
