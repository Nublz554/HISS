"""Central guard for audited, scope-aware tool execution."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from audit_log import ActionAudit, is_allowed_target


class ToolGuard:
    def __init__(self, audit_path: str | Path | None = None):
        self.audit = ActionAudit(audit_path)

    def check(self, tool: str, arguments: dict[str, Any], *, target: str = "", approved: bool = False) -> None:
        if target and not is_allowed_target(target):
            self.audit.record(tool, arguments, target=target, approved=approved)
            raise PermissionError("Target is outside the configured lab/bounty scope")
        record = self.audit.record(tool, arguments, target=target, approved=approved)
        if record["classification"] in {"destructive", "external_side_effect"} and not approved:
            raise PermissionError("Human approval required before this action")

    def run(self, tool: str, arguments: dict[str, Any], operation: Callable[[], Any], *, target: str = "", approved: bool = False) -> Any:
        self.check(tool, arguments, target=target, approved=approved)
        return operation()
