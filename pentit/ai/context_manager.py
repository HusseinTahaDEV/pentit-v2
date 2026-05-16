"""Context Manager for PENTIT AI conversations."""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass, field
from datetime import datetime
from collections import deque

@dataclass
class ContextEntry:
    """A single context entry."""
    role: str
    content: str
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)

class ContextWindow:
    """Manages a rolling context window."""

    def __init__(self, max_tokens: int = 100000):
        self.max_tokens = max_tokens
        self.entries: deque = deque()
        self._token_count = 0

    def add(self, role: str, content: str, metadata: Optional[Dict[str, Any]] = None):
        """Add an entry to the context."""
        entry = ContextEntry(
            role=role,
            content=content,
            metadata=metadata or {},
        )
        self.entries.append(entry)
        self._token_count += self._estimate_tokens(content)

        while self._token_count > self.max_tokens and self.entries:
            removed = self.entries.popleft()
            self._token_count -= self._estimate_tokens(removed.content)

    def _estimate_tokens(self, text: str) -> int:
        """Rough estimate of token count."""
        return len(text) // 4

    def get_messages(self) -> List[Dict[str, str]]:
        """Get messages in OpenAI format."""
        return [{"role": e.role, "content": e.content} for e in self.entries]

    def get_system_messages(self) -> List[Dict[str, str]]:
        """Get system messages only."""
        return [
            {"role": e.role, "content": e.content}
            for e in self.entries
            if e.role == "system"
        ]

    def clear(self):
        """Clear all entries."""
        self.entries.clear()
        self._token_count = 0

    def get_token_count(self) -> int:
        """Get estimated token count."""
        return self._token_count

class ContextManager:
    """Manages conversation context for AI interactions."""

    def __init__(self, max_tokens: int = 100000):
        self.context_window = ContextWindow(max_tokens)
        self.session_data: Dict[str, Any] = {}
        self.target_data: Dict[str, Any] = {}
        self.finding_data: List[Dict[str, Any]] = []

    def add_user_message(self, content: str):
        """Add a user message."""
        self.context_window.add("user", content)

    def add_assistant_message(self, content: str):
        """Add an assistant message."""
        self.context_window.add("assistant", content)

    def add_system_message(self, content: str, metadata: Optional[Dict[str, Any]] = None):
        """Add a system message."""
        self.context_window.add("system", content, metadata)

    def add_tool_result(self, tool_name: str, result: Any):
        """Add a tool execution result."""
        content = f"[Tool: {tool_name}]\nResult: {result}"
        self.context_window.add("system", content, {"type": "tool_result", "tool": tool_name})

    def set_session_data(self, key: str, value: Any):
        """Store session-level data."""
        self.session_data[key] = value

    def get_session_data(self, key: str, default: Any = None) -> Any:
        """Retrieve session-level data."""
        return self.session_data.get(key, default)

    def set_target_data(self, key: str, value: Any):
        """Store target-level data."""
        self.target_data[key] = value

    def get_target_data(self, key: str, default: Any = None) -> Any:
        """Retrieve target-level data."""
        return self.target_data.get(key, default)

    def add_finding(self, finding: Dict[str, Any]):
        """Add a security finding."""
        self.finding_data.append(finding)

    def get_findings(self) -> List[Dict[str, Any]]:
        """Get all findings."""
        return self.finding_data.copy()

    def get_context_summary(self) -> Dict[str, Any]:
        """Get a summary of current context."""
        return {
            "token_count": self.context_window.get_token_count(),
            "message_count": len(self.context_window.entries),
            "session_keys": list(self.session_data.keys()),
            "target_keys": list(self.target_data.keys()),
            "findings_count": len(self.finding_data),
        }

    def get_messages_for_ai(self) -> List[Dict[str, str]]:
        """Get messages formatted for AI provider."""
        return self.context_window.get_messages()

    def clear(self):
        """Clear all context."""
        self.context_window.clear()
        self.session_data.clear()
        self.target_data.clear()
        self.finding_data.clear()

    def create_snapshot(self) -> Dict[str, Any]:
        """Create a snapshot of current context."""
        return {
            "messages": list(self.context_window.entries),
            "session_data": self.session_data.copy(),
            "target_data": self.target_data.copy(),
            "findings": self.finding_data.copy(),
            "timestamp": datetime.now().isoformat(),
        }

    def restore_snapshot(self, snapshot: Dict[str, Any]):
        """Restore context from a snapshot."""
        self.context_window.clear()
        for entry in snapshot.get("messages", []):
            if isinstance(entry, dict):
                self.context_window.add(
                    entry.get("role", "user"),
                    entry.get("content", ""),
                    entry.get("metadata", {}),
                )
            else:
                self.context_window.add(entry.role, entry.content, entry.metadata)

        self.session_data = snapshot.get("session_data", {}).copy()
        self.target_data = snapshot.get("target_data", {}).copy()
        self.finding_data = snapshot.get("findings", []).copy()
