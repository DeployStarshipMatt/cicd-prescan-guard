#!/usr/bin/env python3
"""Typed cross-domain companion adapter seam for cicd-prescan-guard (Pure Python 3.11+ Stdlib).

Centralizes loading and invocation of companion guard modules
(``prescan_workflow_scanner``, ``secrets_ip_guard``, ``rate_limit_guard``,
``auth_rbac_guard``, ``audit_trail``, ``backup_recovery``, and
``contract_schemas``) so ``prescan_guard.py`` depends on a single typed
adapter boundary rather than directly importing cross-domain modules.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any


def _load_sibling_module(name: str, *, anchor_file: str | Path | None = None) -> ModuleType | None:
    """Load a regular non-symlink sibling .py file without mutating sys.path (safe under python3 -I)."""
    if not isinstance(name, str) or not name.isidentifier():
        return None
    base_file = Path(anchor_file) if anchor_file is not None else Path(__file__)
    sibling = base_file.resolve().with_name(f"{name}.py")
    if not sibling.is_file() or sibling.is_symlink():
        return None
    spec = importlib.util.spec_from_file_location(name, sibling)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if sys.modules.get(name) is mod:
            sys.modules.pop(name, None)
        raise
    return mod


try:
    import prescan_workflow_scanner
except ImportError:  # pragma: no cover - isolated -I invocation loads sibling directly
    prescan_workflow_scanner = _load_sibling_module("prescan_workflow_scanner")  # type: ignore[assignment]

try:
    import secrets_ip_guard
except ImportError:  # pragma: no cover - standalone copy without companion module
    secrets_ip_guard = None  # type: ignore[assignment]

try:
    import rate_limit_guard
except ImportError:  # pragma: no cover - standalone copy without companion module
    rate_limit_guard = None  # type: ignore[assignment]

try:
    import auth_rbac_guard
except ImportError:  # pragma: no cover - standalone copy without companion module
    auth_rbac_guard = None  # type: ignore[assignment]

try:
    import audit_trail
except ImportError:  # pragma: no cover - standalone copy without companion module
    audit_trail = None  # type: ignore[assignment]

try:
    import backup_recovery
except ImportError:  # pragma: no cover - standalone copy without companion module
    backup_recovery = None  # type: ignore[assignment]

try:
    import contract_schemas
except ImportError:  # pragma: no cover - standalone copy without companion module
    contract_schemas = None  # type: ignore[assignment]


COMPANION_MODULE_NAMES: tuple[str, ...] = (
    "prescan_workflow_scanner",
    "secrets_ip_guard",
    "rate_limit_guard",
    "auth_rbac_guard",
    "audit_trail",
    "backup_recovery",
    "contract_schemas",
)


@dataclass(frozen=True)
class CompanionRegistry:
    """Typed snapshot of companion guard modules bound through this adapter seam."""

    workflow_scanner: ModuleType | None
    secrets_ip_guard: ModuleType | None
    rate_limit_guard: ModuleType | None
    auth_rbac_guard: ModuleType | None
    audit_trail: ModuleType | None
    backup_recovery: ModuleType | None
    contract_schemas: ModuleType | None

    def available_names(self) -> tuple[str, ...]:
        """Return canonical names of companion modules currently loaded."""
        pairs = (
            ("prescan_workflow_scanner", self.workflow_scanner),
            ("secrets_ip_guard", self.secrets_ip_guard),
            ("rate_limit_guard", self.rate_limit_guard),
            ("auth_rbac_guard", self.auth_rbac_guard),
            ("audit_trail", self.audit_trail),
            ("backup_recovery", self.backup_recovery),
            ("contract_schemas", self.contract_schemas),
        )
        return tuple(name for name, mod in pairs if mod is not None)


def get_companion_registry() -> CompanionRegistry:
    """Return a typed registry view of all companion modules resolved by this adapter."""
    return CompanionRegistry(
        workflow_scanner=prescan_workflow_scanner,
        secrets_ip_guard=secrets_ip_guard,
        rate_limit_guard=rate_limit_guard,
        auth_rbac_guard=auth_rbac_guard,
        audit_trail=audit_trail,
        backup_recovery=backup_recovery,
        contract_schemas=contract_schemas,
    )


def scan_workflow_text(
    rel_path: str,
    content: str,
    *,
    scanner_mod: ModuleType | None = None,
    use_default: bool = True,
) -> list[dict[str, Any]]:
    """Scan a GitHub Actions workflow file through the workflow scanner adapter seam."""
    mod = prescan_workflow_scanner if (scanner_mod is None and use_default) else scanner_mod
    if mod is None:
        raise ValueError("prescan_workflow_scanner module is required to scan GitHub Actions workflows")
    return mod.scan_workflow_text(rel_path, content)


def validate_report_payload(
    report: object,
    *,
    schema_mod: ModuleType | None = None,
    use_default: bool = True,
) -> list[str] | None:
    """Validate a prescan report via contract_schemas; return None if schema module is unavailable."""
    mod = contract_schemas if (schema_mod is None and use_default) else schema_mod
    if mod is None:
        return None
    return mod.validate_prescan_report(report)


def validate_sarif_payload(
    payload: object,
    *,
    schema_mod: ModuleType | None = None,
    use_default: bool = True,
) -> list[str] | None:
    """Validate a SARIF v2.1.0 payload via contract_schemas; return None if schema module is unavailable."""
    mod = contract_schemas if (schema_mod is None and use_default) else schema_mod
    if mod is None:
        return None
    return mod.validate_sarif_report(payload)


def default_rbac_policy_filename(
    *,
    rbac_mod: ModuleType | None = None,
    use_default: bool = True,
) -> str:
    """Return the configured default RBAC policy filename."""
    mod = auth_rbac_guard if (rbac_mod is None and use_default) else rbac_mod
    return mod.DEFAULT_RBAC_POLICY_FILE if mod is not None else ".prescan-rbac.json"


def enforce_rbac_action(
    policy_path: Path,
    *,
    actor: str,
    action: str,
    resource: str,
    rbac_mod: ModuleType | None = None,
    use_default: bool = True,
) -> str | None:
    """Load and evaluate an RBAC policy; return an error string on denial/error or None if allowed."""
    mod = auth_rbac_guard if (rbac_mod is None and use_default) else rbac_mod
    if mod is None:
        return "auth_rbac_guard module is required to enforce an RBAC policy"
    try:
        policy = mod.load_rbac_policy(policy_path)
    except ValueError as exc:
        return str(exc)
    clean_actor = (actor or "").strip()
    principal = mod.Principal(actor=clean_actor, roles=()) if clean_actor else None
    decision = mod.authorize(principal, action, policy, resource=resource)
    if not decision.allowed:
        return f"RBAC denied action '{action}' for actor '{clean_actor or '<anonymous>'}': {decision.reason}"
    return None


def append_audit_event(
    log_path: Path,
    *,
    actor: str,
    action: str,
    resource: str,
    outcome: str,
    details: dict[str, Any] | None = None,
    audit_mod: ModuleType | None = None,
    use_default: bool = True,
) -> str | None:
    """Append a structured audit event; return an error string on failure or None on success."""
    mod = audit_trail if (audit_mod is None and use_default) else audit_mod
    if mod is None:
        return "audit_trail module is required for --audit-log"
    clean_actor = (actor or "").strip() or "local-cli"
    try:
        mod.append_event(
            log_path,
            actor=clean_actor,
            action=action,
            resource=resource,
            outcome=outcome,
            details=details or {},
        )
    except ValueError as exc:
        return str(exc)
    return None


def load_denylist_config(
    denylist_path: Path,
    *,
    secrets_mod: ModuleType | None = None,
    use_default: bool = True,
) -> Any:
    """Load a denylist configuration via secrets_ip_guard."""
    mod = secrets_ip_guard if (secrets_mod is None and use_default) else secrets_mod
    if mod is None:
        raise ValueError("secrets_ip_guard module is required to load a denylist file")
    return mod.load_denylist(denylist_path)


def load_quota_tracker(
    quota_config_path: Path,
    *,
    rate_mod: ModuleType | None = None,
    use_default: bool = True,
) -> tuple[Any, Any]:
    """Load a quota configuration and construct a ScanQuotaTracker via rate_limit_guard."""
    mod = rate_limit_guard if (rate_mod is None and use_default) else rate_mod
    if mod is None:
        raise ValueError("rate_limit_guard module is required to load a quota config file")
    quota_config = mod.load_quota_config(quota_config_path)
    return mod.ScanQuotaTracker(quota_config), quota_config


def check_invocation_rate_limit(
    scope_key: str,
    rate_limiter: Any,
    *,
    rate_mod: ModuleType | None = None,
    use_default: bool = True,
) -> tuple[Any, Any]:
    """Check invocation rate against rate_limit_guard."""
    mod = rate_limit_guard if (rate_mod is None and use_default) else rate_mod
    if mod is None:
        raise ValueError("rate_limit_guard module is required to enforce a rate limiter")
    return mod.check_invocation_rate(scope_key, rate_limiter)
