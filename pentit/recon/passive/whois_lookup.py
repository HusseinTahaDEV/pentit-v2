"""WHOIS lookup module."""

from typing import Dict, Any, Optional
import whois
from datetime import datetime

from pentit.utils.logger import get_logger

class WHOISLookup:
    """WHOIS information lookup."""

    def __init__(self, target: str):
        self.target = target
        self.logger = get_logger("recon.whois")
        self.info: Dict[str, Any] = {}

    def lookup(self) -> Dict[str, Any]:
        """Perform WHOIS lookup."""
        try:
            self.logger.info(f"Performing WHOIS lookup for {self.target}")
            
            w = whois.whois(self.target)
            
            if w:
                self.info = {
                    "domain_name": w.domain_name,
                    "registrar": w.registrar,
                    "creation_date": self._format_date(w.creation_date),
                    "expiration_date": self._format_date(w.expiration_date),
                    "updated_date": self._format_date(w.updated_date),
                    "name_servers": w.name_servers,
                    "status": w.status,
                    "emails": w.emails,
                    "dnssec": w.dnssec,
                    "country": getattr(w, "country", None),
                    "state": getattr(w, "state", None),
                    "city": getattr(w, "city", None),
                    "org": getattr(w, "org", None),
                }
                
                self.logger.success("WHOIS lookup successful")
            
            return self.info
            
        except whois.parser.PywhoisError as e:
            self.logger.error(f"WHOIS lookup failed: {e}")
            return {"error": str(e)}
        except Exception as e:
            self.logger.error(f"WHOIS lookup error: {e}")
            return {"error": str(e)}

    def _format_date(self, date_value: Any) -> Optional[str]:
        """Format date for output."""
        if date_value is None:
            return None
        
        if isinstance(date_value, (datetime, str)):
            if isinstance(date_value, str):
                return date_value
            return date_value.isoformat()
        
        if isinstance(date_value, list):
            return [self._format_date(d) for d in date_value]
        
        return str(date_value)

    def get_info(self) -> Dict[str, Any]:
        """Get WHOIS information."""
        return self.info
