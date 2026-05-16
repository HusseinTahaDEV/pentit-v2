"""PENTIT Vulnerabilities Module."""

from pentit.vulns.cve_scanner import CVEScanner, CVE
from pentit.vulns.web_vulns import WebVulnScanner, WebVulnerability
from pentit.vulns.network_vulns import NetworkVulnScanner, NetworkVulnerability

__all__ = [
    "CVEScanner",
    "CVE",
    "WebVulnScanner",
    "WebVulnerability",
    "NetworkVulnScanner",
    "NetworkVulnerability",
]
