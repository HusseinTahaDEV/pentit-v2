"""Memory - Session state and context management."""

import json
from typing import Dict, Any, Optional, List
from datetime import datetime
from pathlib import Path

from pentit.utils.logger import get_logger

class MemoryStore:
    """In-memory storage for session data."""

    def __init__(self):
        self._store: Dict[str, Any] = {}

    def set(self, key: str, value: Any):
        """Store a value."""
        self._store[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        """Retrieve a value."""
        return self._store.get(key, default)

    def delete(self, key: str):
        """Delete a value."""
        if key in self._store:
            del self._store[key]

    def exists(self, key: str) -> bool:
        """Check if key exists."""
        return key in self._store

    def clear(self):
        """Clear all data."""
        self._store.clear()

    def keys(self) -> List[str]:
        """Get all keys."""
        return list(self._store.keys())

    def items(self) -> List[tuple]:
        """Get all items."""
        return list(self._store.items())

class Memory:
    """Intelligent memory system for tracking context across phases."""

    def __init__(self, session_id: str):
        self.session_id = session_id
        self.logger = get_logger("memory")
        
        self.store = MemoryStore()
        self.persistent_store = MemoryStore()
        
        self._history: List[Dict[str, Any]] = []
        self._context: Dict[str, Any] = {}

    def remember(self, key: str, value: Any):
        """Store information in memory."""
        self.store.set(key, value)
        self._add_to_history("remember", key, value)
        self.logger.debug(f"Remembered: {key}")

    def recall(self, key: str, default: Any = None) -> Any:
        """Recall information from memory."""
        value = self.store.get(key, default)
        if value is not None:
            self.logger.debug(f"Recalled: {key}")
        return value

    def forget(self, key: str):
        """Forget information from memory."""
        self.store.delete(key)
        self._add_to_history("forget", key)

    def update_context(self, context: Dict[str, Any]):
        """Update the context dictionary."""
        self._context.update(context)

    def get_context(self) -> Dict[str, Any]:
        """Get current context."""
        return self._context.copy()

    def add_finding(self, finding: Dict[str, Any]):
        """Add a finding to the memory."""
        findings = self.recall("findings", [])
        findings.append(finding)
        self.remember("findings", findings)
        self.logger.info(f"Added finding: {finding.get('title', 'Unknown')}")

    def get_findings(self) -> List[Dict[str, Any]]:
        """Get all findings."""
        return self.recall("findings", [])

    def add_target(self, target: Dict[str, Any]):
        """Add target information."""
        targets = self.recall("targets", [])
        targets.append(target)
        self.remember("targets", targets)

    def get_targets(self) -> List[Dict[str, Any]]:
        """Get all targets."""
        return self.recall("targets", [])

    def add_command(self, command: str, output: str):
        """Add a command and its output."""
        commands = self.recall("commands", [])
        commands.append({
            "command": command,
            "output": output,
            "timestamp": datetime.now().isoformat(),
        })
        self.remember("commands", commands)

    def get_commands(self) -> List[Dict[str, Any]]:
        """Get all commands."""
        return self.recall("commands", [])

    def save_to_disk(self, session_dir: Path):
        """Save memory state to disk."""
        session_dir.mkdir(parents=True, exist_ok=True)
        
        memory_file = session_dir / "memory.json"
        data = {
            "session_id": self.session_id,
            "store": dict(self.store.items()),
            "history": self._history,
            "context": self._context,
        }
        
        with open(memory_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        self.logger.debug(f"Saved memory to {memory_file}")

    def load_from_disk(self, session_dir: Path):
        """Load memory state from disk."""
        memory_file = session_dir / "memory.json"
        
        if not memory_file.exists():
            return
        
        with open(memory_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        
        for key, value in data.get("store", {}).items():
            self.store.set(key, value)
        
        self._history = data.get("history", [])
        self._context = data.get("context", {})
        
        self.logger.debug(f"Loaded memory from {memory_file}")

    def _add_to_history(self, action: str, key: str, value: Any = None):
        """Add action to history."""
        entry = {
            "action": action,
            "key": key,
            "value": value,
            "timestamp": datetime.now().isoformat(),
        }
        self._history.append(entry)

    def get_history(self) -> List[Dict[str, Any]]:
        """Get action history."""
        return self._history.copy()

    def search(self, query: str) -> List[Any]:
        """Search memory for query."""
        results = []
        query_lower = query.lower()
        
        for key in self.store.keys():
            value = self.store.get(key)
            if isinstance(value, str):
                if query_lower in value.lower():
                    results.append(value)
            elif isinstance(value, dict):
                if query_lower in str(value).lower():
                    results.append(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        if query_lower in str(item).lower():
                            results.append(item)
                            break
        
        return results

    def get_statistics(self) -> Dict[str, Any]:
        """Get memory statistics."""
        return {
            "session_id": self.session_id,
            "keys_count": len(self.store.keys()),
            "history_count": len(self._history),
            "findings_count": len(self.get_findings()),
            "targets_count": len(self.get_targets()),
            "commands_count": len(self.get_commands()),
        }

    def clear(self):
        """Clear all memory."""
        self.store.clear()
        self._history.clear()
        self._context.clear()
        self.logger.debug("Cleared all memory")
