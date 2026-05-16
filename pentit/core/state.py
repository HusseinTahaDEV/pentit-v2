"""Session state management for PENTIT."""

from typing import Dict, Any, Optional, List
from datetime import datetime
from dataclasses import dataclass, field
from enum import Enum

class SessionStatus(Enum):
    """Session status values."""
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

@dataclass
class SessionState:
    """Represents the state of a penetration testing session."""
    
    session_id: str
    target: str
    status: SessionStatus = SessionStatus.CREATED
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    
    current_phase: str = "init"
    phase_results: Dict[str, Any] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    targets: List[Dict[str, Any]] = field(default_factory=list)
    commands: List[Dict[str, Any]] = field(default_factory=list)
    
    options: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert state to dictionary."""
        return {
            "session_id": self.session_id,
            "target": self.target,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "current_phase": self.current_phase,
            "phase_results": self.phase_results,
            "findings": self.findings,
            "targets": self.targets,
            "commands": self.commands,
            "options": self.options,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionState":
        """Create state from dictionary."""
        data = data.copy()
        if "status" in data and isinstance(data["status"], str):
            data["status"] = SessionStatus(data["status"])
        return cls(**data)

    def update(self):
        """Update the updated_at timestamp."""
        self.updated_at = datetime.now()

    def start(self):
        """Mark session as started."""
        self.status = SessionStatus.RUNNING
        self.started_at = datetime.now()
        self.update()

    def pause(self):
        """Pause the session."""
        self.status = SessionStatus.PAUSED
        self.update()

    def resume(self):
        """Resume the session."""
        self.status = SessionStatus.RUNNING
        self.update()

    def complete(self):
        """Mark session as completed."""
        self.status = SessionStatus.COMPLETED
        self.completed_at = datetime.now()
        self.update()

    def fail(self):
        """Mark session as failed."""
        self.status = SessionStatus.FAILED
        self.completed_at = datetime.now()
        self.update()

    def cancel(self):
        """Cancel the session."""
        self.status = SessionStatus.CANCELLED
        self.completed_at = datetime.now()
        self.update()

    def set_phase(self, phase: str):
        """Set the current phase."""
        self.current_phase = phase
        self.update()

    def add_finding(self, finding: Dict[str, Any]):
        """Add a finding."""
        self.findings.append(finding)
        self.update()

    def add_target(self, target: Dict[str, Any]):
        """Add a target."""
        self.targets.append(target)
        self.update()

    def add_command(self, command: str, output: str):
        """Add a command and output."""
        self.commands.append({
            "command": command,
            "output": output,
            "timestamp": datetime.now().isoformat(),
        })
        self.update()

    def get_duration(self) -> Optional[float]:
        """Get session duration in seconds."""
        if self.started_at:
            end = self.completed_at or datetime.now()
            return (end - self.started_at).total_seconds()
        return None

    def get_summary(self) -> Dict[str, Any]:
        """Get session summary."""
        return {
            "session_id": self.session_id,
            "target": self.target,
            "status": self.status.value,
            "phase": self.current_phase,
            "findings_count": len(self.findings),
            "targets_count": len(self.targets),
            "duration": self.get_duration(),
        }
