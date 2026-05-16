"""Reasoning engine for intelligent decision making."""

from typing import Dict, Any, List, Optional
from enum import Enum

from pentit.utils.logger import get_logger

class ReasoningType(Enum):
    """Types of reasoning strategies."""
    CHAIN_OF_THOUGHT = "chain_of_thought"
    TREE_OF_THOUGHT = "tree_of_thought"
    REACT = "react"
    SELF_CORRECTION = "self_correction"

class ReasoningStep:
    """Represents a single reasoning step."""
    
    def __init__(self, step_id: int, thought: str, action: Optional[str] = None, result: Optional[Any] = None):
        self.step_id = step_id
        self.thought = thought
        self.action = action
        self.result = result

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_id": self.step_id,
            "thought": self.thought,
            "action": self.action,
            "result": str(self.result) if self.result else None,
        }

class ReasoningEngine:
    """AI-powered reasoning engine for penetration testing decisions."""

    def __init__(self, ai_provider=None):
        self.logger = get_logger("reasoning")
        self.ai_provider = ai_provider
        self.reasoning_history: List[ReasoningStep] = []
        self.max_steps = 10

    def reason(self, problem: str, reasoning_type: ReasoningType = ReasoningType.CHAIN_OF_THOUGHT) -> str:
        """Perform reasoning on a problem."""
        self.logger.debug(f"Starting {reasoning_type.value} reasoning on: {problem}")
        
        if reasoning_type == ReasoningType.CHAIN_OF_THOUGHT:
            return self._chain_of_thought(problem)
        elif reasoning_type == ReasoningType.TREE_OF_THOUGHT:
            return self._tree_of_thought(problem)
        elif reasoning_type == ReasoningType.REACT:
            return self._react(problem)
        elif reasoning_type == ReasoningType.SELF_CORRECTION:
            return self._self_correction(problem)
        else:
            raise ValueError(f"Unknown reasoning type: {reasoning_type}")

    def _chain_of_thought(self, problem: str) -> str:
        """Chain of Thought reasoning."""
        steps = []
        
        step1 = ReasoningStep(1, f"Analyzing the problem: {problem}")
        steps.append(step1)
        
        step2 = ReasoningStep(2, "Breaking down into sub-problems")
        steps.append(step2)
        
        step3 = ReasoningStep(3, "Identifying key factors")
        steps.append(step3)
        
        step4 = ReasoningStep(4, "Developing solution path")
        steps.append(step4)
        
        self.reasoning_history.extend(steps)
        
        return "\n".join(f"Step {s.step_id}: {s.thought}" for s in steps)

    def _tree_of_thought(self, problem: str) -> str:
        """Tree of Thought reasoning for complex decisions."""
        branches = [
            ("Branch A", "First approach path"),
            ("Branch B", "Alternative approach path"),
            ("Branch C", "Risk-adjusted approach"),
        ]
        
        output = [f"Analyzing: {problem}", ""]
        
        for branch_name, description in branches:
            output.append(f"  {branch_name}: {description}")
        
        best_branch = max(branches, key=lambda x: len(x[1]))
        output.append(f"\nSelected: {best_branch[0]}")
        
        return "\n".join(output)

    def _react(self, problem: str) -> str:
        """ReAct (Reasoning + Acting) reasoning."""
        steps = []
        
        step1 = ReasoningStep(1, "Reason: Analyzing the target")
        step1.action = "collect_initial_info"
        steps.append(step1)
        
        step2 = ReasoningStep(2, "Act: Execute reconnaissance")
        step2.result = "collected_target_data"
        steps.append(step2)
        
        step3 = ReasoningStep(3, "Reason: Identify next steps based on results")
        step3.action = "plan_next_phase"
        steps.append(step3)
        
        self.reasoning_history.extend(steps)
        
        return "\n".join(
            f"Step {s.step_id}: {s.thought}" + 
            (f" -> Action: {s.action}" if s.action else "") +
            (f" -> Result: {s.result}" if s.result else "")
            for s in steps
        )

    def _self_correction(self, problem: str) -> str:
        """Self-Correction reasoning."""
        steps = []
        
        step1 = ReasoningStep(1, "Initial hypothesis: " + problem)
        steps.append(step1)
        
        step2 = ReasoningStep(2, "Reviewing assumption")
        step2.action = "validate_assumption"
        steps.append(step2)
        
        step3 = ReasoningStep(3, "Correcting: Refined approach")
        steps.append(step3)
        
        self.reasoning_history.extend(steps)
        
        return "\n".join(f"Step {s.step_id}: {s.thought}" for s in steps)

    def get_history(self) -> List[Dict[str, Any]]:
        """Get reasoning history."""
        return [s.to_dict() for s in self.reasoning_history]

    def clear_history(self):
        """Clear reasoning history."""
        self.reasoning_history.clear()

    def suggest_attack_paths(self, findings: List[Dict[str, Any]]) -> List[str]:
        """Suggest attack paths based on findings."""
        paths = []
        
        vuln_types = set(f.get("type") for f in findings)
        
        if "sql_injection" in vuln_types:
            paths.append("SQL Injection -> Data Extraction -> Database Takeover")
        
        if "xss" in vuln_types:
            paths.append("XSS -> Session Hijacking -> Account Compromise")
        
        if "weak_creds" in vuln_types:
            paths.append("Weak Credentials -> Brute Force -> System Access")
        
        if "outdated_software" in vuln_types:
            paths.append("Outdated Software -> Known Exploit -> System Compromise")
        
        return paths
