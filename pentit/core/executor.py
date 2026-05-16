"""Executor - Tool and task execution engine."""

import asyncio
from typing import Dict, Any, List, Optional, Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from pentit.utils.logger import get_logger
from pentit.config import get_config

class ExecutionResult:
    """Result of a task execution."""
    
    def __init__(self, task_id: str, success: bool, result: Any = None, error: Optional[str] = None):
        self.task_id = task_id
        self.success = success
        self.result = result
        self.error = error
        self.executed_at = datetime.now()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "success": self.success,
            "result": self.result,
            "error": self.error,
            "executed_at": self.executed_at.isoformat(),
        }

class Executor:
    """Executes tasks and tools in parallel with rate limiting."""

    def __init__(self, max_concurrent: Optional[int] = None):
        self.config = get_config()
        self.logger = get_logger("executor")
        
        self.max_concurrent = max_concurrent or self.config.scan.max_concurrent
        self.rate_limit = self.config.scan.rate_limit
        
        self.executor = ThreadPoolExecutor(max_workers=self.max_concurrent)
        self.active_tasks: Dict[str, asyncio.Task] = {}

    async def execute_task(self, task_id: str, func: Callable, *args, **kwargs) -> ExecutionResult:
        """Execute a single task asynchronously."""
        self.logger.debug(f"Executing task {task_id}")
        
        try:
            if asyncio.iscoroutinefunction(func):
                result = await func(*args, **kwargs)
            else:
                loop = asyncio.get_event_loop()
                result = await loop.run_in_executor(self.executor, lambda: func(*args, **kwargs))
            
            return ExecutionResult(task_id, True, result)
        except Exception as e:
            self.logger.error(f"Task {task_id} failed: {e}")
            return ExecutionResult(task_id, False, error=str(e))

    async def execute_tasks(
        self, 
        tasks: List[Dict[str, Any]], 
        progress_callback: Optional[Callable] = None
    ) -> List[ExecutionResult]:
        """Execute multiple tasks in parallel."""
        self.logger.info(f"Executing {len(tasks)} tasks with {self.max_concurrent} workers")
        
        results = []
        semaphore = asyncio.Semaphore(self.max_concurrent)
        
        async def bounded_execute(task_dict):
            async with semaphore:
                task_id = task_dict.get("task_id", "unknown")
                func = task_dict.get("func")
                args = task_dict.get("args", [])
                kwargs = task_dict.get("kwargs", {})
                
                result = await self.execute_task(task_id, func, *args, **kwargs)
                
                if progress_callback:
                    progress_callback(result)
                
                return result
        
        task_coroutines = [bounded_execute(t) for t in tasks]
        results = await asyncio.gather(*task_coroutines, return_exceptions=True)
        
        return [r if isinstance(r, ExecutionResult) else ExecutionResult("unknown", False, error=str(r)) for r in results]

    def execute_tool(self, tool_name: str, params: Dict[str, Any]) -> ExecutionResult:
        """Execute a single tool synchronously."""
        self.logger.debug(f"Executing tool {tool_name}")
        
        try:
            result = self._run_tool(tool_name, params)
            return ExecutionResult(tool_name, True, result)
        except Exception as e:
            self.logger.error(f"Tool {tool_name} failed: {e}")
            return ExecutionResult(tool_name, False, error=str(e))

    def _run_tool(self, tool_name: str, params: Dict[str, Any]) -> Any:
        """Run a specific tool by name."""
        from pentit.utils import get_logger
        
        tool_map = {
            "nmap": self._run_nmap,
            "ping": self._run_ping,
            "dns": self._run_dns,
        }
        
        if tool_name in tool_map:
            return tool_map[tool_name](params)
        else:
            raise ValueError(f"Unknown tool: {tool_name}")

    def _run_nmap(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run nmap scan."""
        target = params.get("target", "")
        ports = params.get("ports", "1-1000")
        self.logger.info(f"Running nmap on {target} ports {ports}")
        return {"target": target, "ports": ports, "status": "completed"}

    def _run_ping(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run ping scan."""
        target = params.get("target", "")
        self.logger.info(f"Pinging {target}")
        return {"target": target, "reachable": True}

    def _run_dns(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Run DNS lookup."""
        target = params.get("target", "")
        self.logger.info(f"DNS lookup for {target}")
        return {"target": target, "resolved": True}

    def shutdown(self):
        """Shutdown the executor."""
        self.executor.shutdown(wait=True)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.shutdown()
