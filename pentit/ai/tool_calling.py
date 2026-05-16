"""Tool Calling system for PENTIT AI."""

from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
import json

from pentit.utils.logger import get_logger

@dataclass
class ToolDefinition:
    """Definition of a callable tool."""
    name: str
    description: str
    parameters: Dict[str, Any]
    handler: Optional[Callable] = None
    enabled: bool = True
    requires_confirmation: bool = False

@dataclass
class ToolCall:
    """Represents a tool call request."""
    tool_name: str
    arguments: Dict[str, Any]
    call_id: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)

@dataclass
class ToolResult:
    """Result of a tool execution."""
    tool_name: str
    success: bool
    result: Any = None
    error: Optional[str] = None
    execution_time: float = 0.0
    call_id: Optional[str] = None

class ToolRegistry:
    """Registry for available tools."""

    def __init__(self):
        self.logger = get_logger("tool_calling")
        self._tools: Dict[str, ToolDefinition] = {}

    def register(
        self,
        name: str,
        description: str,
        parameters: Dict[str, Any],
        handler: Optional[Callable] = None,
        requires_confirmation: bool = False,
    ):
        """Register a new tool."""
        tool_def = ToolDefinition(
            name=name,
            description=description,
            parameters=parameters,
            handler=handler,
            requires_confirmation=requires_confirmation,
        )
        self._tools[name] = tool_def
        self.logger.debug(f"Registered tool: {name}")

    def unregister(self, name: str):
        """Unregister a tool."""
        if name in self._tools:
            del self._tools[name]
            self.logger.debug(f"Unregistered tool: {name}")

    def get_tool(self, name: str) -> Optional[ToolDefinition]:
        """Get a tool by name."""
        return self._tools.get(name)

    def list_tools(self) -> List[str]:
        """List all registered tool names."""
        return list(self._tools.keys())

    def get_tool_schemas(self) -> List[Dict[str, Any]]:
        """Get tool schemas for AI function calling."""
        schemas = []
        for tool in self._tools.values():
            if tool.enabled:
                schemas.append({
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                })
        return schemas

class ToolCalling:
    """Manages tool calling for AI agents."""

    def __init__(self):
        self.logger = get_logger("tool_calling")
        self.registry = ToolRegistry()
        self._call_history: List[ToolCall] = []
        self._setup_default_tools()

    def _setup_default_tools(self):
        """Setup default Pentest tools."""
        self.registry.register(
            name="nmap_scan",
            description="Perform nmap port scan on target",
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target IP or hostname"},
                    "ports": {"type": "string", "description": "Port range (e.g., 1-1000)"},
                    "flags": {"type": "string", "description": "Additional nmap flags"},
                },
                "required": ["target"],
            },
        )

        self.registry.register(
            name="dns_lookup",
            description="Perform DNS lookup on domain",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to lookup"},
                    "record_type": {"type": "string", "description": "DNS record type (A, MX, TXT, etc.)"},
                },
                "required": ["domain"],
            },
        )

        self.registry.register(
            name="whois_lookup",
            description="Perform WHOIS lookup on domain",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Domain to lookup"},
                },
                "required": ["domain"],
            },
        )

        self.registry.register(
            name="web_request",
            description="Make HTTP request to web server",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL to request"},
                    "method": {"type": "string", "description": "HTTP method (GET, POST, etc.)"},
                    "headers": {"type": "object", "description": "Request headers"},
                    "body": {"type": "string", "description": "Request body"},
                },
                "required": ["url"],
            },
        )

        self.registry.register(
            name="check_exploit",
            description="Check if target is vulnerable to exploit",
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target IP or hostname"},
                    "cve_id": {"type": "string", "description": "CVE ID to check"},
                },
                "required": ["target", "cve_id"],
            },
            requires_confirmation=True,
        )

    def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> ToolResult:
        """Execute a tool by name."""
        start_time = datetime.now()
        
        tool_def = self.registry.get_tool(tool_name)
        if not tool_def:
            return ToolResult(
                tool_name=tool_name,
                success=False,
                error=f"Tool not found: {tool_name}",
            )

        if not tool_def.enabled:
            return ToolResult(
                tool_name=tool_name,
                success=False,
                error=f"Tool disabled: {tool_name}",
            )

        self.logger.info(f"Calling tool: {tool_name} with args: {arguments}")

        try:
            if tool_def.handler:
                result = tool_def.handler(**arguments)
            else:
                result = self._execute_default_handler(tool_name, arguments)
            
            execution_time = (datetime.now() - start_time).total_seconds()
            
            tool_call = ToolCall(tool_name=tool_name, arguments=arguments)
            self._call_history.append(tool_call)
            
            return ToolResult(
                tool_name=tool_name,
                success=True,
                result=result,
                execution_time=execution_time,
            )
        except Exception as e:
            execution_time = (datetime.now() - start_time).total_seconds()
            self.logger.error(f"Tool {tool_name} failed: {e}")
            return ToolResult(
                tool_name=tool_name,
                success=False,
                error=str(e),
                execution_time=execution_time,
            )

    def _execute_default_handler(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        """Execute default handler for built-in tools."""
        if tool_name == "nmap_scan":
            return {"status": "simulated", "target": arguments.get("target")}
        elif tool_name == "dns_lookup":
            return {"status": "simulated", "domain": arguments.get("domain")}
        elif tool_name == "whois_lookup":
            return {"status": "simulated", "domain": arguments.get("domain")}
        elif tool_name == "web_request":
            return {"status": "simulated", "url": arguments.get("url")}
        elif tool_name == "check_exploit":
            return {"status": "simulated", "target": arguments.get("target")}
        else:
            return {"status": "no_handler"}

    def parse_ai_response(self, response: str) -> List[ToolCall]:
        """Parse AI response for tool calls."""
        tool_calls = []
        
        try:
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0].strip()
                data = json.loads(json_str)
                
                if isinstance(data, list):
                    for item in data:
                        if "tool" in item and "args" in item:
                            tool_calls.append(ToolCall(
                                tool_name=item["tool"],
                                arguments=item["args"],
                            ))
                elif isinstance(data, dict) and "tool" in data:
                    tool_calls.append(ToolCall(
                        tool_name=data["tool"],
                        arguments=data.get("args", {}),
                    ))
        except Exception as e:
            self.logger.warning(f"Failed to parse tool calls: {e}")
        
        return tool_calls

    def get_call_history(self) -> List[Dict[str, Any]]:
        """Get tool call history."""
        return [
            {
                "tool_name": tc.tool_name,
                "arguments": tc.arguments,
                "timestamp": tc.timestamp.isoformat(),
            }
            for tc in self._call_history
        ]

    def clear_history(self):
        """Clear call history."""
        self._call_history.clear()
