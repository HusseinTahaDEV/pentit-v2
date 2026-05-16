"""Configuration system for PENTIT."""

import os
import json
from pathlib import Path
from typing import Any, Optional, Dict, List
from dataclasses import dataclass, field

DEFAULT_CONFIG_DIR = Path.home() / ".pentit"
DEFAULT_CONFIG_FILE = DEFAULT_CONFIG_DIR / "config.json"

@dataclass
class AIConfig:
    """AI provider configuration."""
    provider: str = "openai"
    model: str = "fast-general"
    api_key: Optional[str] = None
    api_url: Optional[str] = "https://blazeai.boxu.dev/api/"
    max_tokens: int = 4096
    temperature: float = 0.7
    timeout: int = 120
    retry_attempts: int = 3
    cache_enabled: bool = True

@dataclass
class ScanConfig:
    """Scanning configuration."""
    max_concurrent: int = 10
    rate_limit: int = 100
    timeout: int = 30
    retries: int = 3
    user_agent: str = "PENTIT/1.0 (Autonomous Penetration Tester)"
    proxy: Optional[str] = None
    stealth_mode: bool = False

@dataclass
class ReconConfig:
    """Reconnaissance configuration."""
    passive_only: bool = False
    subdomain_wordlist: str = "/usr/share/wordlists/subdomains.txt"
    dns_server: str = "8.8.8.8"
    shodan_api_key: Optional[str] = None
    censys_api_id: Optional[str] = None
    censys_api_secret: Optional[str] = None

@dataclass
class ExploitConfig:
    """Exploitation configuration."""
    auto_exploit: bool = False
    exploit_db_path: Optional[str] = None
    msf_path: Optional[str] = None
    payload_encoder: str = "shikata_ga_nai"
    listener_port: int = 4444
    listener_host: str = "0.0.0.0"

@dataclass
class ReportConfig:
    """Reporting configuration."""
    output_dir: str = "~/.pentit/reports"
    format: str = "markdown"
    include_evidence: bool = True
    include_screenshots: bool = False
    executive_summary: bool = True
    technical_details: bool = True

@dataclass
class SessionConfig:
    """Session management configuration."""
    session_dir: str = "~/.pentit/sessions"
    auto_save: bool = True
    save_interval: int = 300
    max_sessions: int = 10
    session_ttl: int = 604800

class Config:
    """Main configuration class for PENTIT."""

    _instance: Optional["Config"] = None

    def __init__(self, config_file: Optional[Path] = None):
        self.config_file = config_file or DEFAULT_CONFIG_FILE
        self.config_dir = self.config_file.parent
        
        self.ai = AIConfig()
        self.scan = ScanConfig()
        self.recon = ReconConfig()
        self.exploit = ExploitConfig()
        self.report = ReportConfig()
        self.session = SessionConfig()

        self.log_level = "INFO"
        self.debug = False
        self.verbose = False
        
        self._load()

    @classmethod
    def get_instance(cls, config_file: Optional[Path] = None) -> "Config":
        """Get singleton config instance."""
        if cls._instance is None:
            cls._instance = cls(config_file)
        return cls._instance

    @classmethod
    def load(cls, config_file: Optional[Path] = None) -> "Config":
        """Load configuration from file."""
        return cls.get_instance(config_file)

    def _load(self):
        """Load configuration from file."""
        if not self.config_file.exists():
            self._create_default_config()
            return

        try:
            with open(self.config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._apply_config(data)
        except Exception as e:
            print(f"Error loading config: {e}")
            self._create_default_config()

    def _apply_config(self, data: Dict[str, Any]):
        """Apply configuration data to config objects."""
        for section, values in data.items():
            if hasattr(self, section):
                config_obj = getattr(self, section)
                if isinstance(config_obj, dict):
                    config_obj.update(values)
                elif hasattr(config_obj, "__dataclass_fields__"):
                    for key, value in values.items():
                        if hasattr(config_obj, key):
                            setattr(config_obj, key, value)

        if "log_level" in data:
            self.log_level = data["log_level"]
        if "debug" in data:
            self.debug = data["debug"]
        if "verbose" in data:
            self.verbose = data["verbose"]

    def _create_default_config(self):
        """Create default configuration file."""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.save()

    def save(self, config_file: Optional[Path] = None):
        """Save configuration to file."""
        save_file = config_file or self.config_file
        save_file.parent.mkdir(parents=True, exist_ok=True)

        data = {
            "ai": self._dataclass_to_dict(self.ai),
            "scan": self._dataclass_to_dict(self.scan),
            "recon": self._dataclass_to_dict(self.recon),
            "exploit": self._dataclass_to_dict(self.exploit),
            "report": self._dataclass_to_dict(self.report),
            "session": self._dataclass_to_dict(self.session),
            "log_level": self.log_level,
            "debug": self.debug,
            "verbose": self.verbose,
        }

        with open(save_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

    def _dataclass_to_dict(self, obj) -> Dict[str, Any]:
        """Convert dataclass to dictionary."""
        if hasattr(obj, "__dataclass_fields__"):
            return {k: getattr(obj, k) for k in obj.__dataclass_fields__}
        return {}

    def get(self, key: str, default: Any = None) -> Any:
        """Get configuration value by key."""
        keys = key.split(".")
        value = self
        for k in keys:
            if hasattr(value, k):
                value = getattr(value, k)
            else:
                return default
        return value

    def set(self, key: str, value: Any):
        """Set configuration value by key."""
        keys = key.split(".")
        target = self
        for k in keys[:-1]:
            if hasattr(target, k):
                target = getattr(target, k)
            else:
                return
        
        if hasattr(target, keys[-1]):
            setattr(target, keys[-1], value)

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "ai": self._dataclass_to_dict(self.ai),
            "scan": self._dataclass_to_dict(self.scan),
            "recon": self._dataclass_to_dict(self.recon),
            "exploit": self._dataclass_to_dict(self.exploit),
            "report": self._dataclass_to_dict(self.report),
            "session": self._dataclass_to_dict(self.session),
            "log_level": self.log_level,
            "debug": self.debug,
            "verbose": self.verbose,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Config":
        """Create configuration from dictionary."""
        config = cls()
        config._apply_config(data)
        return config

def get_config() -> Config:
    """Get the global configuration instance."""
    return Config.get_instance()
