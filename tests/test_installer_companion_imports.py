"""The installed hook must carry every module its scanner imports.

prescan_guard.py imports each companion module (denylist, rate limits, RBAC, audit trail,
backup/recovery, contract schemas) inside try/except ImportError and skips that companion's
checks when the import fails. So if a companion is split into helper modules and the installer
does not copy the helpers, an installed hook quietly stops running those checks. These tests
install into a temporary repository and check that every copied module imports there, and that
every module in this repository that a shipped module imports is also listed in pyproject.toml.
"""

from __future__ import annotations

import ast
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import install_prescan_guard  # noqa: E402

COMPANIONS = ("secrets_ip_guard", "rate_limit_guard", "auth_rbac_guard", "audit_trail", "backup_recovery", "contract_schemas")
LOCAL_MODULES = {p.stem for p in ROOT.glob("*.py")}


def local_imports(module: str) -> set[str]:
    tree = ast.parse((ROOT / f"{module}.py").read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names & LOCAL_MODULES


def local_closure(roots: tuple[str, ...]) -> set[str]:
    seen: set[str] = set()
    todo = list(roots)
    while todo:
        module = todo.pop()
        if module in seen:
            continue
        seen.add(module)
        todo.extend(local_imports(module) - seen)
    return seen


class InstalledCompanionImportTests(unittest.TestCase):
    def test_every_installed_companion_imports_from_the_hook_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            install_prescan_guard.install(repo)
            hook_dir = repo / ".git"
            for module in COMPANIONS:
                with self.subTest(module=module):
                    result = subprocess.run(
                        [sys.executable, "-I", "-B", "-c", f"import sys; sys.path.insert(0, {str(hook_dir)!r}); import {module}"],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr.strip().splitlines()[-1:] or result.stderr)

    def test_installer_copies_every_local_module_the_scanner_needs(self) -> None:
        needed = local_closure(("prescan_guard",)) - {"prescan_guard"}
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            install_prescan_guard.install(repo)
            copied = {p.stem for p in (repo / ".git").glob("*.py")}
        self.assertEqual(needed - copied, set())

    def test_pyproject_lists_every_local_module_a_shipped_module_imports(self) -> None:
        listed = set(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["py-modules"])
        self.assertEqual(local_closure(tuple(listed)) - listed, set())


if __name__ == "__main__":
    unittest.main()
