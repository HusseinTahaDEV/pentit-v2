"""Version information for PENTIT."""

__version__ = "1.0.0"
__version_info__ = tuple(int(x) for x in __version__.split("."))
__version_tuple__ = __version_info__

VERSION = __version__
VERSION_INFO = __version_info__

# Build metadata
BUILD_DATE = "2026-05-02"
BUILD_NUMBER = "1.0.0-stable"

# Feature flags
FEATURES = {
    "ai_enhanced": True,
    "parallel_execution": True,
    "stealth_scanning": True,
    "auto_exploitation": False,  # Disabled by default for safety
    "interactive_mode": True,
    "report_generation": True,
}

# Supported target types
SUPPORTED_TARGETS = [
    "ip",           # Single IP address
    "cidr",         # CIDR notation (e.g., 192.168.1.0/24)
    "hostname",     # Domain name
    "url",          # Full URL
    "domain",       # Domain name
    "file",         # File containing targets
    "range",        # IP range (e.g., 192.168.1.1-192.168.1.254)
]

# Module capabilities
MODULES = {
    "recon": {
        "passive": ["subdomain_enum", "dns_records", "whois", "osint", "leak_search", "certificate_search"],
        "active": ["dns_zone_transfer", "reverse_dns", "banner_grabbing", "web_crawl"],
        "ai_enhanced": ["smart_recon", "context_analyzer", "pattern_recognition"],
    },
    "scanning": {
        "network": ["port_scan", "service_detection", "os_fingerprint", "version_detection"],
        "ai_enhanced": ["smart_scan", "protocol_analysis", "anomaly_detection", "adaptive_scan"],
    },
    "enumeration": {
        "web": ["directory_bruteforce", "tech_detection", "parameter_discovery", "api_enum", "cms_scan"],
        "service": ["smb", "ldap", "smtp", "ftp", "mysql", "mssql", "redis", "mongodb"],
    },
    "vulnerabilities": {
        "cve": ["cve_scan", "nvd_integration", "exploitdb_search"],
        "web": ["sql_injection", "xss", "csrf", "ssrf", "idor", "auth_bypass"],
        "network": ["smb_vulns", "dns_vulns", "ssl_vulns", "smtp_vulns"],
    },
    "exploitation": {
        "automated": ["exploit_runner", "payload_generator", "shell_handler"],
        "post": ["priv_esc", "credential_dump", "lateral_movement", "persistence"],
    },
}
