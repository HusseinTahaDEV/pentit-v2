"""Planner - Task planning and execution strategy."""

from typing import Dict, Any, List, Optional
from datetime import datetime

from pentit.utils.logger import get_logger

class Task:
    """Represents a single task in the plan."""
    
    def __init__(
        self,
        task_id: str,
        name: str,
        module: str,
        action: str,
        params: Optional[Dict[str, Any]] = None,
        priority: int = 5,
        depends_on: Optional[List[str]] = None,
    ):
        self.task_id = task_id
        self.name = name
        self.module = module
        self.action = action
        self.params = params or {}
        self.priority = priority
        self.depends_on = depends_on or []
        self.status = "pending"
        self.result: Optional[Dict[str, Any]] = None
        self.created_at = datetime.now()
        self.started_at: Optional[datetime] = None
        self.completed_at: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "name": self.name,
            "module": self.module,
            "action": self.action,
            "params": self.params,
            "priority": self.priority,
            "depends_on": self.depends_on,
            "status": self.status,
            "result": self.result,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }

class Plan:
    """Execution plan containing tasks."""
    
    def __init__(self, target: str):
        self.target = target
        self.tasks: List[Task] = []
        self.created_at = datetime.now()

    def add_task(self, task: Task):
        """Add a task to the plan."""
        self.tasks.append(task)

    def get_task(self, task_id: str) -> Optional[Task]:
        """Get a task by ID."""
        for task in self.tasks:
            if task.task_id == task_id:
                return task
        return None

    def get_ready_tasks(self) -> List[Task]:
        """Get tasks that are ready to execute (dependencies met)."""
        ready = []
        for task in self.tasks:
            if task.status != "pending":
                continue
            all_deps = []
            for dep_id in task.depends_on:
                dep_task = self.get_task(dep_id)
                if dep_task is None:
                    all_deps.append(False)
                else:
                    all_deps.append(dep_task.status == "completed")
            if all(all_deps):
                ready.append(task)
        return sorted(ready, key=lambda t: t.priority, reverse=True)

    def get_pending_count(self) -> int:
        """Get count of pending tasks."""
        return sum(1 for t in self.tasks if t.status == "pending")

    def get_completed_count(self) -> int:
        """Get count of completed tasks."""
        return sum(1 for t in self.tasks if t.status == "completed")

    def is_complete(self) -> bool:
        """Check if all tasks are complete."""
        return all(t.status in ("completed", "skipped", "failed") for t in self.tasks)

class Planner:
    """Task planner for penetration testing operations."""

    def __init__(self, target: str):
        self.target = target
        self.logger = get_logger("planner")
        self._task_counter = 0

    def create_plan(self, options: Optional[Dict[str, Any]] = None) -> Plan:
        """Create an execution plan for the target."""
        options = options or {}
        plan = Plan(self.target)
        
        self._add_recon_tasks(plan, options)
        self._add_scanning_tasks(plan, options)
        self._add_enum_tasks(plan, options)
        self._add_vuln_tasks(plan, options)
        
        self.logger.info(f"Created plan with {len(plan.tasks)} tasks")
        return plan

    def _add_recon_tasks(self, plan: Plan, options: Dict[str, Any]):
        """Add reconnaissance tasks to the plan."""
        plan.add_task(Task(
            task_id=self._next_id(),
            name="Passive Reconnaissance",
            module="recon.passive",
            action="passive_recon",
            params={"target": self.target},
            priority=10,
        ))
        
        plan.add_task(Task(
            task_id=self._next_id(),
            name="Subdomain Enumeration",
            module="recon.passive",
            action="subdomain_enum",
            params={"target": self.target},
            priority=8,
        ))

    def _add_scanning_tasks(self, plan: Plan, options: Dict[str, Any]):
        """Add scanning tasks to the plan."""
        plan.add_task(Task(
            task_id=self._next_id(),
            name="Port Scanning",
            module="scanning",
            action="port_scan",
            params={"target": self.target},
            priority=9,
        ))
        
        plan.add_task(Task(
            task_id=self._next_id(),
            name="Service Detection",
            module="scanning",
            action="service_detection",
            params={"target": self.target},
            priority=7,
        ))

    def _add_enum_tasks(self, plan: Plan, options: Dict[str, Any]):
        """Add enumeration tasks to the plan."""
        plan.add_task(Task(
            task_id=self._next_id(),
            name="Web Enumeration",
            module="enum.web",
            action="web_enum",
            params={"target": self.target},
            priority=6,
        ))

    def _add_vuln_tasks(self, plan: Plan, options: Dict[str, Any]):
        """Add vulnerability assessment tasks to the plan."""
        plan.add_task(Task(
            task_id=self._next_id(),
            name="CVE Scanning",
            module="vulns",
            action="cve_scan",
            params={"target": self.target},
            priority=5,
        ))

    def _next_id(self) -> str:
        """Generate next task ID."""
        self._task_counter += 1
        return f"task_{self._task_counter}"
