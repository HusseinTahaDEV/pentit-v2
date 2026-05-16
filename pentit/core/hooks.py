"""Hook system for extensibility."""

from typing import Dict, Any, List, Callable, Optional
from datetime import datetime

from pentit.utils.logger import get_logger

class Hook:
    """Represents a hook callback."""
    
    def __init__(self, name: str, callback: Callable, priority: int = 5):
        self.name = name
        self.callback = callback
        self.priority = priority
        self.enabled = True
        self.call_count = 0
        self.last_called: Optional[datetime] = None

    def execute(self, *args, **kwargs) -> Any:
        """Execute the hook callback."""
        if not self.enabled:
            return None
        
        try:
            result = self.callback(*args, **kwargs)
            self.call_count += 1
            self.last_called = datetime.now()
            return result
        except Exception as e:
            logger = get_logger("hooks")
            logger.error(f"Hook {self.name} failed: {e}")
            return None

class HookSystem:
    """System for managing hooks and events."""

    def __init__(self):
        self.logger = get_logger("hooks")
        self._hooks: Dict[str, List[Hook]] = {}

    def register(self, event: str, callback: Callable, priority: int = 5, name: Optional[str] = None):
        """Register a hook for an event."""
        hook_name = name or callback.__name__
        hook = Hook(hook_name, callback, priority)
        
        if event not in self._hooks:
            self._hooks[event] = []
        
        self._hooks[event].append(hook)
        self._hooks[event].sort(key=lambda h: h.priority, reverse=True)
        
        self.logger.debug(f"Registered hook '{hook_name}' for event '{event}'")

    def unregister(self, event: str, hook_name: str):
        """Unregister a hook."""
        if event not in self._hooks:
            return
        
        self._hooks[event] = [h for h in self._hooks[event] if h.name != hook_name]
        self.logger.debug(f"Unregistered hook '{hook_name}' from event '{event}'")

    def trigger(self, event: str, *args, **kwargs) -> List[Any]:
        """Trigger all hooks for an event."""
        if event not in self._hooks:
            return []
        
        results = []
        for hook in self._hooks[event]:
            if hook.enabled:
                result = hook.execute(*args, **kwargs)
                results.append(result)
        
        return results

    def enable(self, event: str, hook_name: str):
        """Enable a specific hook."""
        self._set_hook_enabled(event, hook_name, True)

    def disable(self, event: str, hook_name: str):
        """Disable a specific hook."""
        self._set_hook_enabled(event, hook_name, False)

    def _set_hook_enabled(self, event: str, hook_name: str, enabled: bool):
        """Set hook enabled state."""
        if event not in self._hooks:
            return
        
        for hook in self._hooks[event]:
            if hook.name == hook_name:
                hook.enabled = enabled
                self.logger.debug(f"Hook '{hook_name}' {'enabled' if enabled else 'disabled'}")

    def list_hooks(self, event: Optional[str] = None) -> Dict[str, List[str]]:
        """List all registered hooks."""
        if event:
            return {event: [h.name for h in self._hooks.get(event, [])]}
        
        return {e: [h.name for h in hooks] for e, hooks in self._hooks.items()}

    def get_hook_stats(self) -> Dict[str, Any]:
        """Get statistics about hook usage."""
        total_hooks = sum(len(hooks) for hooks in self._hooks.values())
        total_calls = sum(h.call_count for hooks in self._hooks.values() for h in hooks)
        
        return {
            "total_hooks": total_hooks,
            "total_calls": total_calls,
            "events_count": len(self._hooks),
            "by_event": {
                event: {
                    "hooks_count": len(hooks),
                    "total_calls": sum(h.call_count for h in hooks),
                }
                for event, hooks in self._hooks.items()
            },
        }

    def clear(self, event: Optional[str] = None):
        """Clear hooks for an event or all events."""
        if event:
            if event in self._hooks:
                del self._hooks[event]
        else:
            self._hooks.clear()
        
        self.logger.debug(f"Cleared hooks for event '{event or 'all'}'")
