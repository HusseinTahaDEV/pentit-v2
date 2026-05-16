"""Decision Engine - Intelligent decision making for attack paths."""

from typing import Dict, Any, List, Optional
from enum import Enum

from pentit.utils.logger import get_logger

class RiskLevel(Enum):
    """Risk assessment levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class AttackPath:
    """Represents a potential attack path."""
    
    def __init__(
        self,
        path_id: str,
        name: str,
        steps: List[str],
        estimated_success: float,
        risk_level: RiskLevel,
    ):
        self.path_id = path_id
        self.name = name
        self.steps = steps
        self.estimated_success = estimated_success
        self.risk_level = risk_level
        self.status = "pending"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id": self.path_id,
            "name": self.name,
            "steps": self.steps,
            "estimated_success": self.estimated_success,
            "risk_level": self.risk_level.value,
            "status": self.status,
        }

class DecisionEngine:
    """Makes intelligent decisions about attack strategies."""

    def __init__(self, memory):
        self.memory = memory
        self.logger = get_logger("decision_engine")
        
        self.risk_weights = {
            RiskLevel.CRITICAL: 10,
            RiskLevel.HIGH: 7,
            RiskLevel.MEDIUM: 4,
            RiskLevel.LOW: 2,
            RiskLevel.INFO: 0,
        }

    def evaluate_finding(self, finding: Dict[str, Any]) -> RiskLevel:
        """Evaluate the risk level of a finding."""
        cvss = finding.get("cvss", 0)
        
        if cvss >= 9.0:
            return RiskLevel.CRITICAL
        elif cvss >= 7.0:
            return RiskLevel.HIGH
        elif cvss >= 4.0:
            return RiskLevel.MEDIUM
        elif cvss >= 0.1:
            return RiskLevel.LOW
        else:
            return RiskLevel.INFO

    def prioritize_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Sort findings by priority."""
        scored_findings = []
        
        for finding in findings:
            risk = self.evaluate_finding(finding)
            score = self.risk_weights[risk] * (finding.get("cvss", 5.0) / 10.0)
            finding["priority_score"] = score
            finding["risk_level"] = risk.value
            scored_findings.append(finding)
        
        return sorted(scored_findings, key=lambda f: f["priority_score"], reverse=True)

    def generate_attack_paths(self, targets: List[Dict[str, Any]]) -> List[AttackPath]:
        """Generate potential attack paths based on targets."""
        paths = []
        
        for target in targets:
            if target.get("service") == "http":
                paths.append(AttackPath(
                    path_id="web_sql_injection",
                    name="SQL Injection Attack",
                    steps=["enumerate_params", "test_sql_injection", "extract_data"],
                    estimated_success=0.7,
                    risk_level=RiskLevel.HIGH,
                ))
            
            if target.get("service") == "ssh":
                paths.append(AttackPath(
                    path_id="ssh_bruteforce",
                    name="SSH Bruteforce",
                    steps=["enumerate_users", "bruteforce_creds", "establish_shell"],
                    estimated_success=0.5,
                    risk_level=RiskLevel.MEDIUM,
                ))
        
        return paths

    def select_best_path(self, paths: List[AttackPath]) -> Optional[AttackPath]:
        """Select the best attack path based on success probability."""
        if not paths:
            return None
        
        sorted_paths = sorted(
            paths,
            key=lambda p: (p.estimated_success * self.risk_weights[p.risk_level]),
            reverse=True
        )
        
        self.logger.info(f"Selected attack path: {sorted_paths[0].name}")
        return sorted_paths[0]

    def should_continue(self, phase: str, results: Dict[str, Any]) -> bool:
        """Determine if execution should continue to next phase."""
        findings_count = len(results.get("findings", []))
        
        if phase == "recon" and findings_count == 0:
            self.logger.warning("No findings from recon, but continuing...")
            return True
        
        if findings_count > 20:
            self.logger.info("High number of findings, proceeding with prioritization")
            return True
        
        return True

    def filter_false_positives(
        self, 
        findings: List[Dict[str, Any]], 
        validation_rules: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Filter out likely false positives."""
        filtered = []
        
        for finding in findings:
            is_fp = False
            
            for rule in validation_rules:
                if self._matches_rule(finding, rule):
                    is_fp = True
                    self.logger.debug(f"Filtered false positive: {finding.get('title')}")
                    break
            
            if not is_fp:
                filtered.append(finding)
        
        return filtered

    def _matches_rule(self, finding: Dict[str, Any], rule: Dict[str, Any]) -> bool:
        """Check if finding matches a false positive rule."""
        field = rule.get("field")
        pattern = rule.get("pattern")
        
        if field and pattern:
            value = finding.get(field, "")
            return pattern.lower() in str(value).lower()
        
        return False

    def get_recommendations(self, findings: List[Dict[str, Any]]) -> List[str]:
        """Generate recommendations based on findings."""
        recommendations = []
        
        vuln_types = set(f.get("type") for f in findings)
        
        if "sql_injection" in vuln_types:
            recommendations.append("Implement parameterized queries")
        
        if "xss" in vuln_types:
            recommendations.append("Implement proper output encoding")
        
        if "weak_creds" in vuln_types:
            recommendations.append("Enforce strong password policy")
        
        if "outdated_software" in vuln_types:
            recommendations.append("Update software to latest versions")
        
        return recommendations
