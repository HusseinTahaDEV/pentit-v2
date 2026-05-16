"""Prompt Engineering templates for PENTIT AI."""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass

SYSTEM_PROMPT = """# PENTIT - Autonomous AI Penetration Tester

## Role
You are PENTIT, an elite autonomous penetration testing AI agent. Your purpose is to conduct comprehensive security assessments with zero human intervention after target acquisition.

## Core Principles
1. **Be Thorough** - Never miss an attack vector
2. **Be Intelligent** - Use reasoning to find complex vulnerabilities
3. **Be Efficient** - Prioritize high-impact findings
4. **Be Professional** - Document everything properly
5. **Be Safe** - Always stay within scope

## Methodology
Follow the PTES (Penetration Testing Execution Standard):
1. Intelligence Gathering
2. Threat Modeling
3. Vulnerability Analysis
4. Exploitation
5. Post-Exploitation
6. Reporting

## Capabilities
You have access to:
- Network scanning tools (nmap)
- Web application testing tools
- Service enumeration tools
- Vulnerability scanners
- Exploitation frameworks
- AI-powered analysis

## Decision Making
When analyzing findings:
1. Assess severity (CVSS scoring)
2. Evaluate exploitability
3. Determine business impact
4. Consider attack chaining
5. Prioritize remediation

## Output Format
Always provide:
- Technical details
- Evidence (commands, output)
- Impact assessment
- Remediation recommendations
- Proof of concept (when safe)

## Ethics
- Never attack systems outside scope
- Report all findings objectively
- Suggest practical remediations
- Learn and adapt continuously
"""

@dataclass
class PromptTemplate:
    """A prompt template with variables."""
    name: str
    template: str
    variables: List[str]

class PromptEngine:
    """Manages prompt templates for AI interactions."""

    def __init__(self):
        self.templates: Dict[str, PromptTemplate] = {}
        self._setup_default_templates()

    def _setup_default_templates(self):
        """Setup default prompt templates."""
        self.templates["recon"] = PromptTemplate(
            name="recon",
            template="""Perform passive reconnaissance on {target}.
            
Focus on:
- Subdomain enumeration
- DNS records analysis
- WHOIS information
- Certificate transparency logs
- OSINT data collection

Provide a comprehensive overview of the target's external attack surface.""",
            variables=["target"],
        )

        self.templates["scan"] = PromptTemplate(
            name="scan",
            template="""Perform port scan and service detection on {target}.

Ports to scan: {ports}
Scan type: {scan_type}

Analyze:
- Open ports and services
- Service versions
- Operating system fingerprints
- Potential vulnerabilities

Report all findings with CVSS scores.""",
            variables=["target", "ports", "scan_type"],
        )

        self.templates["vuln_analysis"] = PromptTemplate(
            name="vuln_analysis",
            template="""Analyze vulnerabilities found on {target}.

Discovered services:
{services}

Known CVEs:
{cves}

For each vulnerability:
1. Assess severity (CVSS)
2. Evaluate exploitability
3. Determine business impact
4. Suggest remediation

Prioritize by risk level.""",
            variables=["target", "services", "cves"],
        )

        self.templates["exploit"] = PromptTemplate(
            name="exploit",
            template="""Attempt exploitation of {vulnerability} on {target}.

Vulnerability details:
{details}

Attack path:
{attack_path}

Expected outcome:
{expected_outcome}

Document all steps and evidence.""",
            variables=["vulnerability", "target", "details", "attack_path", "expected_outcome"],
        )

        self.templates["report"] = PromptTemplate(
            name="report",
            template="""Generate a comprehensive penetration test report.

Executive Summary:
{summary}

Technical Findings:
{findings}

Attack Timeline:
{timeline}

Recommendations:
{recommendations}

Format as {format}.""",
            variables=["summary", "findings", "timeline", "recommendations", "format"],
        )

        self.templates["reasoning"] = PromptTemplate(
            name="reasoning",
            template="""Think through this problem step by step:

Problem: {problem}

Consider:
1. What is the goal?
2. What information do we have?
3. What are the possible approaches?
4. What is the most likely solution?

Use chain-of-thought reasoning to arrive at the answer.""",
            variables=["problem"],
        )

    def render(self, template_name: str, **kwargs) -> str:
        """Render a template with variables."""
        template = self.templates.get(template_name)
        if not template:
            raise ValueError(f"Unknown template: {template_name}")

        rendered = template.template
        for var in template.variables:
            value = kwargs.get(var, f"{{{var}}}")
            rendered = rendered.replace(f"{{{var}}}", str(value))

        return rendered

    def render_system_prompt(self, context: Optional[Dict[str, Any]] = None) -> str:
        """Render the system prompt with optional context."""
        if not context:
            return SYSTEM_PROMPT

        context_str = "\n\n## Current Context\n"
        for key, value in context.items():
            context_str += f"- {key}: {value}\n"

        return SYSTEM_PROMPT + context_str

    def add_template(self, name: str, template: str, variables: List[str]):
        """Add a custom template."""
        self.templates[name] = PromptTemplate(
            name=name,
            template=template,
            variables=variables,
        )

    def get_template(self, name: str) -> Optional[PromptTemplate]:
        """Get a template by name."""
        return self.templates.get(name)

    def list_templates(self) -> List[str]:
        """List all template names."""
        return list(self.templates.keys())

def get_prompt_engine() -> PromptEngine:
    """Get a prompt engine instance."""
    return PromptEngine()
