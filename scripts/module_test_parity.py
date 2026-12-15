#!/usr/bin/env python3
"""Static Module-to-Test & Packaging Parity Gate (Pure Python 3.11+ Stdlib).

Zero runtime dependencies. Enforces that every shipped Python module in the
repository (root ``*.py`` and ``scripts/*.py``) compiles cleanly, has at least
one direct ``tests/test_*.py`` importer with active ``unittest.TestCase``
methods, satisfies ``pyproject.toml`` packaging import closure, and preserves
direct characterization coverage for ``auth_rbac_tokens.py``.

Exit codes:
  0 - All parity checks passed with zero findings.
  1 - One or more parity findings detected.
  2 - Invalid CLI arguments or invalid/missing ``--repo`` directory.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

AUTH_TOKEN_MODULE = "auth_rbac_tokens"
AUTH_TOKEN_TEST_PATH = "tests/test_auth_rbac_tokens.py"
AUTH_TOKEN_REQUIRED_SYMBOLS: tuple[str, ...] = (
    "Principal",
    "mint_signed_token",
    "verify_signed_token",
)


class CliInputError(ValueError):
    """Raised when CLI input arguments or repository root validation fails."""


@dataclass(frozen=True)
class ParityFinding:
    """Single deterministic finding emitted by the module test parity gate."""

    rule_id: str
    severity: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "ruleId": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class TestModuleAnalysis:
    """AST summary of a single ``tests/test_*.py`` module."""

    rel_path: str
    imported_modules: frozenset[str]
    active_test_methods: int
    referenced_names: frozenset[str]


def _add_finding(
    findings: list[ParityFinding],
    rule_id: str,
    path: str,
    message: str,
    severity: str = "high",
) -> None:
    findings.append(ParityFinding(rule_id=rule_id, severity=severity, path=path, message=message))


def _validate_repo_root(raw_repo: str) -> Path:
    """Validate and resolve ``--repo`` fail-closed without following symlinks."""
    if not isinstance(raw_repo, str) or not raw_repo.strip() or "\x00" in raw_repo:
        raise CliInputError("--repo must be a non-empty path without NUL bytes")
    candidate = Path(raw_repo)
    if not os.path.lexists(candidate):
        raise CliInputError(f"repository directory does not exist: {raw_repo}")
    if candidate.is_symlink():
        raise CliInputError(f"repository root must not be a symlink: {raw_repo}")
    if not candidate.is_dir():
        raise CliInputError(f"repository path is not a directory: {raw_repo}")
    try:
        return candidate.resolve(strict=True)
    except OSError as exc:
        raise CliInputError(f"unable to resolve repository root {raw_repo}: {exc}") from exc


def _check_regular_contained_file(
    repo_root: Path,
    candidate: Path,
    rel_path: str,
    findings: list[ParityFinding],
) -> Path | None:
    """Verify ``candidate`` is a regular non-symlink file strictly inside ``repo_root``."""
    if candidate.is_symlink():
        _add_finding(findings, "MOD-PATH-01", rel_path, "Refusing symlinked file in parity scan.")
        return None
    if not candidate.is_file():
        _add_finding(findings, "MOD-PATH-01", rel_path, "Expected regular file but found non-file entry.")
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        _add_finding(findings, "MOD-PATH-01", rel_path, f"Unable to resolve path safely: {exc}")
        return None
    if not resolved.is_relative_to(repo_root):
        _add_finding(findings, "MOD-PATH-01", rel_path, "Resolved path escapes repository root.")
        return None
    return resolved


def _check_contained_subdir(
    repo_root: Path,
    name: str,
    findings: list[ParityFinding],
) -> Path | None:
    """Return a contained child directory if present; record MOD-PATH-01 if unsafe."""
    candidate = repo_root / name
    if not os.path.lexists(candidate):
        return None
    if candidate.is_symlink() or not candidate.is_dir():
        _add_finding(
            findings,
            "MOD-PATH-01",
            name,
            f"Expected regular directory for {name}/ (refusing symlink or non-directory).",
        )
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        _add_finding(findings, "MOD-PATH-01", name, f"Unable to resolve directory {name}/: {exc}")
        return None
    if not resolved.is_relative_to(repo_root):
        _add_finding(findings, "MOD-PATH-01", name, f"Resolved directory {name}/ escapes repository root.")
        return None
    return resolved


def _read_and_parse_python(
    resolved_path: Path,
    rel_path: str,
    findings: list[ParityFinding],
) -> ast.Module | None:
    """Read, UTF-8 decode, AST-parse, and compile a Python file without writing bytecode."""
    try:
        raw = resolved_path.read_bytes()
    except OSError as exc:
        _add_finding(findings, "MOD-SYNTAX-01", rel_path, f"Unable to read Python file: {exc}")
        return None
    if b"\x00" in raw:
        _add_finding(findings, "MOD-SYNTAX-01", rel_path, "Python file contains NUL bytes.")
        return None
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        _add_finding(findings, "MOD-SYNTAX-01", rel_path, f"Invalid UTF-8 encoding: {exc}")
        return None
    try:
        tree = ast.parse(source, filename=rel_path)
        compile(tree, rel_path, "exec")
    except (SyntaxError, ValueError, RecursionError) as exc:
        _add_finding(findings, "MOD-SYNTAX-01", rel_path, f"Python syntax or compile error: {exc}")
        return None
    return tree


def _extract_top_level_imports(tree: ast.Module) -> frozenset[str]:
    """Return module identifiers imported by top-level (non-relative) import statements."""
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts:
                    imported.add(f"scripts.{parts[1]}" if parts[0] == "scripts" and len(parts) >= 2 else parts[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            parts = node.module.split(".")
            if parts[0] == "scripts":
                if len(parts) >= 2:
                    imported.add(f"scripts.{parts[1]}")
                else:
                    for alias in node.names:
                        if alias.name and alias.name != "*":
                            imported.add(f"scripts.{alias.name}")
            else:
                imported.add(parts[0])
    return frozenset(imported)


def _is_constant_bool(node: ast.expr, expected: bool) -> bool:
    """Return True iff AST node is a literal boolean equal to ``expected``."""
    return isinstance(node, ast.Constant) and isinstance(node.value, bool) and node.value is expected


def _is_unconditional_skip_decorator(dec: ast.expr) -> bool:
    """Return True if decorator unconditionally skips a TestCase class or method."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    name = target.id if isinstance(target, ast.Name) else (target.attr if isinstance(target, ast.Attribute) else "")
    if name == "skip":
        return True
    if isinstance(dec, ast.Call) and dec.args:
        if name == "skipIf" and _is_constant_bool(dec.args[0], True):
            return True
        if name == "skipUnless" and _is_constant_bool(dec.args[0], False):
            return True
    return False


def _base_name(expr: ast.expr) -> str:
    """Return dotted name for a class base expression, or empty string."""
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        prefix = _base_name(expr.value)
        return f"{prefix}.{expr.attr}" if prefix else expr.attr
    return ""


def _collect_ast_names(subtree: ast.AST, out: set[str]) -> None:
    """Record referenced identifier and attribute names from an AST subtree."""
    for node in ast.walk(subtree):
        if isinstance(node, ast.Name):
            out.add(node.id)
        elif isinstance(node, ast.Attribute):
            out.add(node.attr)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            for alias in node.names:
                if alias.name:
                    out.add(alias.name)


def _analyze_test_module(rel_path: str, tree: ast.Module) -> TestModuleAnalysis:
    """Analyze a parsed ``tests/test_*.py`` module for imports, active TestCases, and names."""
    imported = _extract_top_level_imports(tree)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]

    testcase_names: set[str] = {"TestCase", "unittest.TestCase", "unittest.IsolatedAsyncioTestCase"}
    changed = True
    while changed:
        changed = False
        for cls in classes:
            if cls.name not in testcase_names and any(_base_name(b) in testcase_names for b in cls.bases):
                testcase_names.add(cls.name)
                changed = True

    active_methods = 0
    referenced: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.ClassDef) and stmt.name in testcase_names:
            if any(_is_unconditional_skip_decorator(dec) for dec in stmt.decorator_list):
                continue
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if any(_is_unconditional_skip_decorator(dec) for dec in item.decorator_list):
                        continue
                    if item.name.startswith("test_"):
                        active_methods += 1
                _collect_ast_names(item, referenced)
        else:
            _collect_ast_names(stmt, referenced)

    return TestModuleAnalysis(
        rel_path=rel_path,
        imported_modules=imported,
        active_test_methods=active_methods,
        referenced_names=frozenset(referenced),
    )


def _load_pyproject_py_modules(repo_root: Path, findings: list[ParityFinding]) -> set[str] | None:
    """Read and validate ``[tool.setuptools].py-modules`` from ``pyproject.toml`` if present."""
    pyproject = repo_root / "pyproject.toml"
    if not os.path.lexists(pyproject):
        return None
    resolved = _check_regular_contained_file(repo_root, pyproject, "pyproject.toml", findings)
    if resolved is None:
        return None
    try:
        raw_toml = resolved.read_bytes()
    except OSError as exc:
        _add_finding(findings, "MOD-PKG-01", "pyproject.toml", f"Unable to read pyproject.toml: {exc}")
        return None
    if b"\x00" in raw_toml:
        _add_finding(findings, "MOD-PKG-01", "pyproject.toml", "pyproject.toml contains NUL bytes.")
        return None
    try:
        data = tomllib.loads(raw_toml.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        _add_finding(findings, "MOD-PKG-01", "pyproject.toml", f"Invalid pyproject.toml: {exc}")
        return None

    tool_cfg = data.get("tool")
    setuptools_cfg = tool_cfg.get("setuptools") if isinstance(tool_cfg, dict) else None
    if not isinstance(setuptools_cfg, dict) or "py-modules" not in setuptools_cfg:
        return None
    raw_modules = setuptools_cfg.get("py-modules")
    if (
        not isinstance(raw_modules, list)
        or not raw_modules
        or not all(isinstance(item, str) and item == item.strip() and item.isidentifier() for item in raw_modules)
    ):
        _add_finding(
            findings,
            "MOD-PKG-01",
            "pyproject.toml",
            "[tool.setuptools].py-modules must be a non-empty list of valid Python module identifiers.",
        )
        return None
    return set(raw_modules)


def _check_pyproject_packaging_closure(
    repo_root: Path,
    root_trees: dict[str, ast.Module],
    findings: list[ParityFinding],
) -> None:
    """Verify ``pyproject.toml`` ``py-modules`` includes the transitive local import closure."""
    listed = _load_pyproject_py_modules(repo_root, findings)
    if listed is None:
        return
    available_root = set(root_trees)
    for mod in sorted(listed - available_root):
        _add_finding(
            findings,
            "MOD-PKG-01",
            "pyproject.toml",
            f"Listed py-module '{mod}' does not exist as a valid root module ({mod}.py).",
        )

    seen: set[str] = set()
    todo = sorted(listed & available_root)
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        deps = _extract_top_level_imports(root_trees[current]) & available_root
        todo.extend(sorted(deps - seen))

    for missing in sorted(seen - listed):
        _add_finding(
            findings,
            "MOD-PKG-01",
            f"{missing}.py",
            f"Root module '{missing}' is imported by a packaged module but missing from pyproject.toml py-modules.",
        )


def _check_auth_token_contract(
    root_trees: dict[str, ast.Module],
    test_analyses: dict[str, TestModuleAnalysis],
    findings: list[ParityFinding],
) -> None:
    """Verify ``auth_rbac_tokens.py`` keeps a live direct characterization suite."""
    if AUTH_TOKEN_MODULE not in root_trees:
        return
    analysis = test_analyses.get(AUTH_TOKEN_TEST_PATH)
    if analysis is None:
        _add_finding(
            findings,
            "MOD-AUTH-01",
            AUTH_TOKEN_TEST_PATH,
            f"Required characterization test module '{AUTH_TOKEN_TEST_PATH}' is missing or failed to parse.",
        )
        return
    if AUTH_TOKEN_MODULE not in analysis.imported_modules:
        _add_finding(
            findings,
            "MOD-AUTH-01",
            AUTH_TOKEN_TEST_PATH,
            f"'{AUTH_TOKEN_TEST_PATH}' must directly import '{AUTH_TOKEN_MODULE}'.",
        )
    if analysis.active_test_methods < 1:
        _add_finding(
            findings,
            "MOD-AUTH-01",
            AUTH_TOKEN_TEST_PATH,
            f"'{AUTH_TOKEN_TEST_PATH}' must define at least one active unittest.TestCase test_* method.",
        )
    missing_syms = [sym for sym in AUTH_TOKEN_REQUIRED_SYMBOLS if sym not in analysis.referenced_names]
    if missing_syms:
        _add_finding(
            findings,
            "MOD-AUTH-01",
            AUTH_TOKEN_TEST_PATH,
            f"'{AUTH_TOKEN_TEST_PATH}' does not reference required token contract symbol(s): {', '.join(missing_syms)}.",
        )


def _scan_production_modules(
    repo_root: Path,
    findings: list[ParityFinding],
) -> tuple[dict[str, ast.Module], dict[str, str]]:
    """Collect and compile root ``*.py`` and ``scripts/*.py`` modules."""
    root_trees: dict[str, ast.Module] = {}
    production_modules: dict[str, str] = {}
    for entry in sorted(repo_root.glob("*.py")):
        if entry.name.startswith("__"):
            continue
        resolved = _check_regular_contained_file(repo_root, entry, entry.name, findings)
        if resolved is None:
            continue
        production_modules[entry.stem] = entry.name
        tree = _read_and_parse_python(resolved, entry.name, findings)
        if tree is not None:
            root_trees[entry.stem] = tree

    scripts_dir = _check_contained_subdir(repo_root, "scripts", findings)
    if scripts_dir is not None:
        for entry in sorted(scripts_dir.glob("*.py")):
            if entry.name.startswith("__"):
                continue
            rel = f"scripts/{entry.name}"
            resolved = _check_regular_contained_file(repo_root, entry, rel, findings)
            if resolved is None:
                continue
            production_modules[f"scripts.{entry.stem}"] = rel
            _read_and_parse_python(resolved, rel, findings)
    return root_trees, production_modules


def _scan_test_modules(
    repo_root: Path,
    findings: list[ParityFinding],
) -> tuple[dict[str, TestModuleAnalysis], list[str]]:
    """Collect, compile, and analyze ``tests/*.py`` modules."""
    test_analyses: dict[str, TestModuleAnalysis] = {}
    checked_test_files: list[str] = []
    tests_dir = _check_contained_subdir(repo_root, "tests", findings)
    if tests_dir is None:
        return test_analyses, checked_test_files
    for entry in sorted(tests_dir.glob("*.py")):
        if entry.name.startswith("__"):
            continue
        rel = f"tests/{entry.name}"
        resolved = _check_regular_contained_file(repo_root, entry, rel, findings)
        if resolved is None:
            continue
        checked_test_files.append(rel)
        tree = _read_and_parse_python(resolved, rel, findings)
        if tree is not None and entry.name.startswith("test_"):
            test_analyses[rel] = _analyze_test_module(rel, tree)
    return test_analyses, checked_test_files


def audit_module_test_parity(repo_path: str | Path) -> dict[str, Any]:
    """Run all static module-to-test, syntax, path, and packaging parity checks."""
    repo_root = _validate_repo_root(str(repo_path))
    findings: list[ParityFinding] = []
    root_trees, production_modules = _scan_production_modules(repo_root, findings)
    test_analyses, checked_test_files = _scan_test_modules(repo_root, findings)

    active_importers: dict[str, list[str]] = {}
    for rel, analysis in sorted(test_analyses.items()):
        if analysis.active_test_methods >= 1:
            for mod in analysis.imported_modules:
                active_importers.setdefault(mod, []).append(rel)

    for mod_key, rel_path in sorted(production_modules.items()):
        if mod_key.startswith("scripts."):
            stem = mod_key.split(".", 1)[1]
            if stem in production_modules:
                importers = sorted(set(active_importers.get(mod_key, [])))
            else:
                importers = sorted(set(active_importers.get(mod_key, [])) | set(active_importers.get(stem, [])))
        else:
            importers = sorted(set(active_importers.get(mod_key, [])))
        if not importers:
            _add_finding(
                findings,
                "MOD-TEST-01",
                rel_path,
                f"Production module '{rel_path}' has no direct tests/test_*.py importer with active TestCase methods.",
            )

    _check_pyproject_packaging_closure(repo_root, root_trees, findings)
    _check_auth_token_contract(root_trees, test_analyses, findings)

    status = "FAIL" if findings else "PASS"
    return {
        "tool": "module_test_parity",
        "version": __version__,
        "status": status,
        "exitCode": 1 if findings else 0,
        "checkedModules": sorted(production_modules.values()),
        "checkedTests": sorted(checked_test_files),
        "findingCount": len(findings),
        "findings": [f.to_dict() for f in findings],
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static module-to-test, syntax, and packaging parity gate.")
    parser.add_argument("--repo", default=".", help="Path to the repository root to audit (default: current directory).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report to stdout.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    try:
        report = audit_module_test_parity(args.repo)
    except CliInputError as exc:
        print(f"module_test_parity: error: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"Module Test Parity -> {report['status']} "
            f"(modules={len(report['checkedModules'])}, "
            f"tests={len(report['checkedTests'])}, "
            f"findings={report['findingCount']})"
        )
        for item in report["findings"]:
            print(f"  [{item['severity'].upper()}] {item['ruleId']} {item['path']} - {item['message']}")
    return int(report["exitCode"])


if __name__ == "__main__":
    raise SystemExit(main())
