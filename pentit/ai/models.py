"""AI Models for PENTIT."""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

class MessageRole(Enum):
    """Message roles in AI conversation."""
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"

@dataclass
class AIMessage:
    """Represents an AI message."""
    role: str
    content: str
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class AIResponse:
    """Represents an AI model response."""
    content: str
    model: str
    provider: str
    tokens_used: int = 0
    finish_reason: str = "stop"
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)

@dataclass
class Finding:
    """Represents a security finding."""
    title: str
    severity: str
    cvss: float
    description: str
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    affected_component: str = ""
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "cvss": self.cvss,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "references": self.references,
            "affected_component": self.affected_component,
            "timestamp": self.timestamp.isoformat(),
        }

@dataclass
class AttackStep:
    """Represents a step in an attack chain."""
    step_number: int
    action: str
    tool: str
    target: str
    result: str
    success: bool
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_number": self.step_number,
            "action": self.action,
            "tool": self.tool,
            "target": self.target,
            "result": self.result,
            "success": self.success,
            "timestamp": self.timestamp.isoformat(),
        }

class SeverityLevel(Enum):
    """Severity levels for findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_cvss(cls, cvss: float) -> "SeverityLevel":
        """Derive severity from CVSS score."""
        if cvss >= 9.0:
            return cls.CRITICAL
        elif cvss >= 7.0:
            return cls.HIGH
        elif cvss >= 4.0:
            return cls.MEDIUM
        elif cvss > 0:
            return cls.LOW
        else:
            return cls.UNKNOWN
