"""Authentication & RBAC Access Control module for cicd-prescan-guard (NSA-RBAC-01).

Pure-stdlib, zero-dependency, fail-closed RBAC authorization, HMAC-SHA256
signed principal tokens, policy file validation, and static CI/CD RBAC
over-privilege scanning.
"""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import json
import re
from pathlib import Path

# Signed principal tokens live in auth_rbac_tokens.py; re-exported so callers keep using this module.
from auth_rbac_tokens import Principal, mint_signed_token, verify_signed_token  # noqa: F401

DEFAULT_RBAC_POLICY_FILE = ".prescan-rbac.json"

DEFAULT_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "viewer": frozenset({"scan:read", "report:export"}),
    "developer": frozenset({"scan:read", "report:export", "scan:run"}),
    "security-auditor": frozenset(
        {"scan:read", "report:export", "scan:run", "rim:verify", "policy:read"}
    ),
    "release-admin": frozenset(
        {
            "scan:read",
            "report:export",
            "scan:run",
            "rim:verify",
            "rim:generate",
            "policy:read",
            "policy:override",
            "hook:install",
        }
    ),
}

_ALLOWED_POLICY_KEYS = frozenset({"roles", "bindings", "denyActions"})
_ALLOWED_BINDING_KEYS = frozenset({"actor", "roles", "resources"})

_OVERPRIV_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "workflow-write-all",
        re.compile(r"^\s*permissions\s*:\s*write-all\b", re.IGNORECASE),
        "Workflow grants blanket 'permissions: write-all' instead of least-privilege scopes (NSA-RBAC-01).",
    ),
    (
        "k8s-cluster-admin-binding",
        re.compile(r"\bcluster-admin\b", re.IGNORECASE),
        "Manifest references 'cluster-admin' role binding; enforce scoped least-privilege RBAC (NSA-RBAC-01).",
    ),
    (
        "wildcard-iam-action",
        re.compile(r'["\']Action["\']\s*:\s*(?:\[\s*)?["\']\*["\']', re.IGNORECASE),
        "IAM policy grants wildcard Action '*' instead of least-privilege actions (NSA-RBAC-01).",
    ),
)


@dataclass(frozen=True)
class AccessDecision:
    """Deterministic authorization decision (default-deny)."""

    allowed: bool
    actor: str
    action: str
    resource: str
    matched_role: str | None
    reason: str


@dataclass(frozen=True)
class RbacFinding:
    """Static over-privileged RBAC/IAM configuration finding."""

    rule_id: str
    severity: str
    category: str
    line: int
    message: str


@dataclass(frozen=True)
class RbacPolicy:
    """Validated RBAC role matrix, actor bindings, and explicit deny rules."""

    roles: dict[str, frozenset[str]]
    bindings: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]
    deny_actions: frozenset[str] = frozenset()
    source_path: str | None = None


def default_rbac_policy() -> RbacPolicy:
    """Return the built-in least-privilege RBAC policy with no default bindings."""
    return RbacPolicy(roles=dict(DEFAULT_ROLE_PERMISSIONS), bindings={})


def _require_nonempty_str_list(items: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        raise ValueError(f"RBAC field '{field_name}' must be a list of strings")
    cleaned: list[str] = []
    for item in items:
        if "\x00" in item:
            raise ValueError(f"RBAC field '{field_name}' contains a NUL byte")
        s = item.strip()
        if s:
            cleaned.append(s)
    return tuple(cleaned)


def _read_policy_json(path: Path) -> dict:
    """Read the policy file as a JSON object with only allowed top-level keys (fail-closed)."""
    if "\x00" in str(path):
        raise ValueError("RBAC policy path contains a NUL byte")
    if not path.is_file():
        raise ValueError(f"RBAC policy file does not exist: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"unable to read RBAC policy file {path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in RBAC policy file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"RBAC policy file {path} must contain a JSON object")

    unknown = sorted(set(data.keys()) - _ALLOWED_POLICY_KEYS)
    if unknown:
        raise ValueError(f"unknown RBAC policy key(s) in {path}: {', '.join(unknown)}")
    return data


def _parse_roles(data: dict) -> dict[str, frozenset[str]]:
    """Default role permissions overlaid with the policy's 'roles' object."""
    roles: dict[str, frozenset[str]] = dict(DEFAULT_ROLE_PERMISSIONS)
    if "roles" in data:
        raw_roles = data["roles"]
        if not isinstance(raw_roles, dict):
            raise ValueError("RBAC field 'roles' must be an object mapping role -> permissions")
        for role_name, perms in raw_roles.items():
            if not isinstance(role_name, str) or not role_name.strip() or "\x00" in role_name:
                raise ValueError("invalid role name in RBAC policy")
            roles[role_name.strip()] = frozenset(_require_nonempty_str_list(perms, f"roles.{role_name}"))
    return roles


def _parse_binding(
    idx: int, entry: object, roles: dict[str, frozenset[str]]
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Validate one binding object; returns (actor, roles, resource patterns)."""
    if not isinstance(entry, dict):
        raise ValueError(f"RBAC binding[{idx}] must be an object")
    unknown_b = sorted(set(entry.keys()) - _ALLOWED_BINDING_KEYS)
    if unknown_b:
        raise ValueError(f"unknown RBAC binding[{idx}] key(s): {', '.join(unknown_b)}")
    actor = entry.get("actor")
    if not isinstance(actor, str) or not actor.strip() or "\x00" in actor:
        raise ValueError(f"RBAC binding[{idx}] requires a non-empty 'actor' string")
    b_roles = _require_nonempty_str_list(entry.get("roles", []), f"bindings[{idx}].roles")
    if not b_roles:
        raise ValueError(f"RBAC binding[{idx}] must assign at least one role")
    for r in b_roles:
        if r not in roles:
            raise ValueError(f"RBAC binding[{idx}] references unknown role '{r}'")
    b_resources = _require_nonempty_str_list(entry.get("resources", ["*"]), f"bindings[{idx}].resources")
    if not b_resources:
        raise ValueError(f"RBAC binding[{idx}] must specify at least one resource pattern")
    return actor.strip(), b_roles, b_resources


def load_rbac_policy(path: Path) -> RbacPolicy:
    """Load and strictly validate a JSON RBAC policy file (fail-closed)."""
    data = _read_policy_json(path)
    roles = _parse_roles(data)
    deny_actions = frozenset(_require_nonempty_str_list(data.get("denyActions", []), "denyActions"))

    bindings: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {}
    raw_bindings = data.get("bindings", [])
    if not isinstance(raw_bindings, list):
        raise ValueError("RBAC field 'bindings' must be a list of binding objects")
    for idx, entry in enumerate(raw_bindings):
        actor_clean, b_roles, b_resources = _parse_binding(idx, entry, roles)
        if actor_clean in bindings:
            raise ValueError(f"duplicate RBAC binding for actor '{actor_clean}'")
        bindings[actor_clean] = (b_roles, b_resources)

    return RbacPolicy(roles=roles, bindings=bindings, deny_actions=deny_actions, source_path=str(path))


def authorize(
    principal: Principal | None,
    action: str,
    policy: RbacPolicy | None = None,
    *,
    resource: str = "*",
) -> AccessDecision:
    """Evaluate default-deny RBAC authorization for `principal` performing `action` on `resource`."""
    pol = policy or default_rbac_policy()
    if principal is None or not principal.actor.strip():
        return AccessDecision(False, "", action, resource, None, "unauthenticated principal (fail-closed)")
    if not isinstance(action, str) or not action.strip():
        return AccessDecision(False, principal.actor, str(action), resource, None, "empty action (fail-closed)")
    act = action.strip()
    if act in pol.deny_actions:
        return AccessDecision(False, principal.actor, act, resource, None, f"action '{act}' explicitly denied by policy")

    effective_roles = list(principal.roles)
    scope_sets: list[tuple[str, ...]] = [principal.resources]
    if principal.actor in pol.bindings:
        bound_roles, bound_resources = pol.bindings[principal.actor]
        effective_roles.extend(bound_roles)
        scope_sets.append(bound_resources)

    res_norm = resource.replace("\\", "/")
    if not all(
        any(fnmatch.fnmatchcase(res_norm, pat.replace("\\", "/")) for pat in scopes)
        for scopes in scope_sets
    ):
        return AccessDecision(
            False,
            principal.actor,
            act,
            resource,
            None,
            f"resource '{resource}' outside principal scope",
        )

    for role in effective_roles:
        perms = pol.roles.get(role)
        if perms is not None and act in perms:
            return AccessDecision(True, principal.actor, act, resource, role, f"allowed by role '{role}'")

    return AccessDecision(
        False,
        principal.actor,
        act,
        resource,
        None,
        f"no assigned role grants action '{act}'",
    )


def scan_workflow_rbac_text(rel_path: str, text: str) -> list[RbacFinding]:
    """Scan workflow/IAM/RBAC text for blanket over-privileged permissions (NSA-RBAC-01)."""
    findings: list[RbacFinding] = []
    norm = rel_path.replace("\\", "/").lower()
    if not (norm.endswith((".yml", ".yaml", ".json", ".tf")) or ".github/workflows/" in norm):
        return findings
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for category, pattern, message in _OVERPRIV_PATTERNS:
            if pattern.search(line):
                findings.append(
                    RbacFinding(
                        rule_id="NSA-RBAC-01",
                        severity="high",
                        category=category,
                        line=idx,
                        message=message,
                    )
                )
    return findings
