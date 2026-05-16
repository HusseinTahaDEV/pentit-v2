"""Session Manager for PENTIT."""

import json
import shutil
from typing import Dict, Any, List, Optional
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field

from pentit.utils.logger import get_logger

@dataclass
class SessionInfo:
    """Information about a session."""
    session_id: str
    target: str
    status: str
    created_at: datetime
    updated_at: datetime
    phase: str = "init"
    findings_count: int = 0
    size_bytes: int = 0

    @classmethod
    def from_directory(cls, session_dir: Path) -> Optional["SessionInfo"]:
        """Load session info from directory."""
        state_file = session_dir / "state.json"
        if not state_file.exists():
            return None
        
        try:
            with open(state_file, "r", encoding="utf-8") as f:
                state = json.load(f)
            
            return cls(
                session_id=state.get("session_id", session_dir.name),
                target=state.get("target", "unknown"),
                status=state.get("status", "unknown"),
                created_at=datetime.fromisoformat(state.get("start_time", datetime.now().isoformat())),
                updated_at=datetime.fromisoformat(state.get("end_time", state.get("start_time", datetime.now().isoformat()))),
                phase=state.get("current_phase", "init"),
                findings_count=len(state.get("findings", [])),
                size_bytes=cls._get_dir_size(session_dir),
            )
        except Exception:
            return None

    @staticmethod
    def _get_dir_size(path: Path) -> int:
        """Get directory size in bytes."""
        total = 0
        for item in path.rglob("*"):
            if item.is_file():
                total += item.stat().st_size
        return total

class SessionManager:
    """Manages PENTIT sessions."""

    def __init__(self, session_dir: Optional[Path] = None):
        self.logger = get_logger("session_manager")
        
        if session_dir:
            self.session_dir = Path(session_dir).expanduser()
        else:
            self.session_dir = Path.home() / ".pentit" / "sessions"
        
        self.session_dir.mkdir(parents=True, exist_ok=True)

    def list_sessions(self) -> List[SessionInfo]:
        """List all available sessions."""
        sessions = []
        
        for session_path in self.session_dir.iterdir():
            if session_path.is_dir():
                info = SessionInfo.from_directory(session_path)
                if info:
                    sessions.append(info)
        
        sessions.sort(key=lambda s: s.updated_at, reverse=True)
        return sessions

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Get session state by ID."""
        session_path = self.session_dir / session_id
        state_file = session_path / "state.json"
        
        if not state_file.exists():
            return None
        
        with open(state_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def save_session(self, session_id: str, state: Dict[str, Any]) -> Path:
        """Save session state."""
        session_path = self.session_dir / session_id
        session_path.mkdir(parents=True, exist_ok=True)
        
        state_file = session_path / "state.json"
        with open(state_file, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
        
        self.logger.info(f"Saved session {session_id}")
        return session_path

    def delete_session(self, session_id: str) -> bool:
        """Delete a session."""
        session_path = self.session_dir / session_id
        
        if not session_path.exists():
            return False
        
        shutil.rmtree(session_path)
        self.logger.info(f"Deleted session {session_id}")
        return True

    def session_exists(self, session_id: str) -> bool:
        """Check if session exists."""
        return (self.session_dir / session_id).exists()

    def create_session(self, target: str, options: Optional[Dict[str, Any]] = None) -> str:
        """Create a new session."""
        session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        state = {
            "session_id": session_id,
            "target": target,
            "status": "created",
            "start_time": datetime.now().isoformat(),
            "options": options or {},
            "phases": {},
        }
        
        self.save_session(session_id, state)
        self.logger.info(f"Created new session {session_id} for target {target}")
        
        return session_id

    def get_session_dir(self, session_id: str) -> Path:
        """Get session directory path."""
        return self.session_dir / session_id

    def get_latest_session(self) -> Optional[str]:
        """Get the most recent session ID."""
        sessions = self.list_sessions()
        return sessions[0].session_id if sessions else None

    def cleanup_old_sessions(self, max_sessions: int = 10):
        """Remove old sessions keeping only the most recent."""
        sessions = self.list_sessions()
        
        if len(sessions) <= max_sessions:
            return
        
        for session in sessions[max_sessions:]:
            self.delete_session(session.session_id)
            self.logger.info(f"Cleaned up old session {session.session_id}")
