"""DNS records module."""

from typing import Dict, List, Any
import dns.resolver
import dns.query
import dns.zone
import dns.exception

from pentit.utils.logger import get_logger
from pentit.config import get_config

class DNSRecords:
    """DNS records lookup and analysis."""

    def __init__(self, target: str):
        self.target = target
        self.config = get_config()
        self.logger = get_logger("recon.dns")
        self.records: Dict[str, List[str]] = {}

    def lookup(self, record_type: str = "A") -> List[str]:
        """Lookup specific DNS record type."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.nameservers = [self.config.recon.dns_server]
            
            answers = resolver.resolve(self.target, record_type)
            
            results = [str(rdata) for rdata in answers]
            self.records[record_type] = results
            
            self.logger.debug(f"{record_type} records for {self.target}: {results}")
            return results
            
        except dns.resolver.NoAnswer:
            self.logger.debug(f"No {record_type} records found")
            return []
        except dns.resolver.NXDOMAIN:
            self.logger.error(f"Domain {self.target} does not exist")
            return []
        except Exception as e:
            self.logger.error(f"DNS lookup failed: {e}")
            return []

    def lookup_all(self) -> Dict[str, List[str]]:
        """Lookup all common DNS record types."""
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR"]
        
        for record_type in record_types:
            self.lookup(record_type)
        
        return self.records

    def reverse_lookup(self, ip: str) -> List[str]:
        """Perform reverse DNS lookup."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            
            answers = resolver.resolve(ip, "PTR")
            results = [str(rdata) for rdata in answers]
            
            self.logger.debug(f"Reverse lookup {ip}: {results}")
            return results
            
        except Exception as e:
            self.logger.debug(f"Reverse lookup failed: {e}")
            return []

    def zone_transfer(self, nameserver: str) -> Dict[str, Any]:
        """Attempt DNS zone transfer."""
        try:
            self.logger.info(f"Attempting zone transfer from {nameserver}")
            
            axfr = dns.query.xfr(nameserver, self.target, timeout=10)
            zone = dns.zone.from_xfr(axfr)
            
            records = {}
            for name, node in zone.nodes.items():
                for rdataset in node.rdatasets:
                    record_type = dns.rdatatype.to_text(rdataset.rdtype)
                    if record_type not in records:
                        records[record_type] = []
                    for rdata in rdataset:
                        records[record_type].append(str(rdata))
            
            self.logger.success(f"Zone transfer successful from {nameserver}")
            return {"success": True, "records": records}
            
        except dns.exception.FormError:
            self.logger.warning(f"Zone transfer refused by {nameserver}")
            return {"success": False, "error": "Transfer refused"}
        except Exception as e:
            self.logger.error(f"Zone transfer failed: {e}")
            return {"success": False, "error": str(e)}

    def get_records(self) -> Dict[str, List[str]]:
        """Get all collected DNS records."""
        return self.records
