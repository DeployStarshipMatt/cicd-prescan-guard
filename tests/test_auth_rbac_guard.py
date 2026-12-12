"""Unit tests for auth_rbac_guard.py (Authentication & RBAC Access Control)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import auth_rbac_guard


SECRET = "test-signing-secret-at-least-32-bytes-long"


class TestSignedTokens(unittest.TestCase):
    def test_mint_and_verify_roundtrip(self) -> None:
        tok = auth_rbac_guard.mint_signed_token(
            "alice",
            ["developer"],
            SECRET,
            ttl_seconds=300,
            resources=["repo:cicd-prescan-guard/*"],
            now=1000,
            token_id="tok-1",
        )
        principal = auth_rbac_guard.verify_signed_token(tok, SECRET, now=1200)
        self.assertEqual(principal.actor, "alice")
        self.assertEqual(principal.roles, ("developer",))
        self.assertEqual(principal.resources, ("repo:cicd-prescan-guard/*",))
        self.assertEqual(principal.token_id, "tok-1")

    def test_expired_tampered_wrong_secret_and_malformed_tokens_fail_closed(self) -> None:
        tok = auth_rbac_guard.mint_signed_token("alice", ["viewer"], SECRET, ttl_seconds=60, now=1000)

        with self.assertRaisesRegex(ValueError, "expired"):
            auth_rbac_guard.verify_signed_token(tok, SECRET, now=1060)

        with self.assertRaisesRegex(ValueError, "signature"):
            auth_rbac_guard.verify_signed_token(tok, "different-secret-at-least-32-bytes-long", now=1010)

        h, p, s = tok.split(".")
        tampered = f"{h}.{p[:-1]}{'A' if p[-1] != 'A' else 'B'}.{s}"
        with self.assertRaises(ValueError):
            auth_rbac_guard.verify_signed_token(tampered, SECRET, now=1010)

        for bad in ("", "not-a-jwt", "a.b", "a.b.c.d", "!!!.@@@.###"):
            with self.assertRaises(ValueError):
                auth_rbac_guard.verify_signed_token(bad, SECRET, now=1010)

    def test_mint_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            auth_rbac_guard.mint_signed_token("", ["viewer"], SECRET)
        with self.assertRaises(ValueError):
            auth_rbac_guard.mint_signed_token("alice", [], SECRET)
        with self.assertRaises(ValueError):
            auth_rbac_guard.mint_signed_token("alice", ["viewer"], "short")
        with self.assertRaises(ValueError):
            auth_rbac_guard.mint_signed_token("alice", ["viewer"], SECRET, ttl_seconds=0)
        with self.assertRaises(ValueError):
            auth_rbac_guard.mint_signed_token("alice", ["viewer"], SECRET, ttl_seconds=True)  # type: ignore[arg-type]


class TestRbacPolicyAndAuthorization(unittest.TestCase):
    def test_default_deny_and_role_hierarchy(self) -> None:
        policy = auth_rbac_guard.default_rbac_policy()
        self.assertFalse(auth_rbac_guard.authorize(None, "scan:read", policy).allowed)

        viewer = auth_rbac_guard.Principal("bob", ("viewer",))
        self.assertTrue(auth_rbac_guard.authorize(viewer, "scan:read", policy).allowed)
        self.assertFalse(auth_rbac_guard.authorize(viewer, "scan:run", policy).allowed)
        self.assertFalse(auth_rbac_guard.authorize(viewer, "policy:override", policy).allowed)

        admin = auth_rbac_guard.Principal("carol", ("release-admin",))
        decision = auth_rbac_guard.authorize(admin, "rim:generate", policy)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.matched_role, "release-admin")

    def test_load_policy_bindings_resource_scope_and_explicit_deny(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pol_path = Path(td) / ".prescan-rbac.json"
            pol_path.write_text(
                json.dumps(
                    {
                        "roles": {"ci-runner": ["scan:run", "rim:verify"]},
                        "bindings": [
                            {
                                "actor": "bot-ci",
                                "roles": ["ci-runner"],
                                "resources": ["repo:org/app-*"],
                            }
                        ],
                        "denyActions": ["policy:override"],
                    }
                ),
                encoding="utf-8",
            )
            policy = auth_rbac_guard.load_rbac_policy(pol_path)
            bot = auth_rbac_guard.Principal("bot-ci", ())
            self.assertTrue(auth_rbac_guard.authorize(bot, "scan:run", policy, resource="repo:org/app-web").allowed)
            self.assertFalse(auth_rbac_guard.authorize(bot, "scan:run", policy, resource="repo:other/secret").allowed)

            # Explicit deny overrides even release-admin
            admin = auth_rbac_guard.Principal("carol", ("release-admin",))
            denied = auth_rbac_guard.authorize(admin, "policy:override", policy)
            self.assertFalse(denied.allowed)
            self.assertIn("explicitly denied", denied.reason)

    def test_load_policy_fails_closed_on_invalid_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with self.assertRaises(ValueError):
                auth_rbac_guard.load_rbac_policy(root / "missing.json")

            non_utf8 = root / "bad.bin"
            non_utf8.write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(ValueError):
                auth_rbac_guard.load_rbac_policy(non_utf8)

            unknown_key = root / "unknown.json"
            unknown_key.write_text(json.dumps({"bogus": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown RBAC policy key"):
                auth_rbac_guard.load_rbac_policy(unknown_key)

            unknown_role = root / "unknown_role.json"
            unknown_role.write_text(
                json.dumps({"bindings": [{"actor": "alice", "roles": ["supergod"]}]}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "unknown role"):
                auth_rbac_guard.load_rbac_policy(unknown_role)

            dup_actor = root / "dup_actor.json"
            dup_actor.write_text(
                json.dumps(
                    {
                        "bindings": [
                            {"actor": "alice", "roles": ["viewer"], "resources": ["repo:alpha"]},
                            {"actor": "alice", "roles": ["developer"], "resources": ["*"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate RBAC binding"):
                auth_rbac_guard.load_rbac_policy(dup_actor)

    def test_binding_cannot_widen_narrow_principal_resource_scope(self) -> None:
        policy = auth_rbac_guard.RbacPolicy(
            roles=dict(auth_rbac_guard.DEFAULT_ROLE_PERMISSIONS),
            bindings={"alice": (("developer",), ("*",))},
        )
        scoped = auth_rbac_guard.Principal("alice", ("developer",), resources=("repo:alpha",))
        self.assertTrue(auth_rbac_guard.authorize(scoped, "scan:run", policy, resource="repo:alpha").allowed)
        denied = auth_rbac_guard.authorize(scoped, "scan:run", policy, resource="repo:beta")
        self.assertFalse(denied.allowed)
        self.assertIn("outside principal scope", denied.reason)


class TestStaticRbacScanning(unittest.TestCase):
    def test_detects_overprivileged_workflow_and_iam_patterns(self) -> None:
        wf = "name: CI\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        findings = auth_rbac_guard.scan_workflow_rbac_text(".github/workflows/ci.yml", wf)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "NSA-RBAC-01")
        self.assertEqual(findings[0].category, "workflow-write-all")

        iam = '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}\n'
        iam_findings = auth_rbac_guard.scan_workflow_rbac_text("infra/policy.json", iam)
        self.assertEqual([f.category for f in iam_findings], ["wildcard-iam-action"])

        k8s = "kind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\n"
        k8s_findings = auth_rbac_guard.scan_workflow_rbac_text("k8s/rbac.yaml", k8s)
        self.assertEqual([f.category for f in k8s_findings], ["k8s-cluster-admin-binding"])

        clean = "name: CI\npermissions:\n  contents: read\n"
        self.assertEqual(auth_rbac_guard.scan_workflow_rbac_text(".github/workflows/ci.yml", clean), [])
        # Non-config source files are skipped
        self.assertEqual(auth_rbac_guard.scan_workflow_rbac_text("README.md", "permissions: write-all\n"), [])


class TestPrescanGuardRbacIntegration(unittest.TestCase):
    def test_cli_rbac_policy_allows_authorized_actor_and_denies_unauthorized(self) -> None:
        import io
        from unittest import mock
        import prescan_guard

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            (repo / ".prescan-rbac.json").write_text(
                json.dumps(
                    {
                        "bindings": [
                            {"actor": "dev-alice", "roles": ["developer"], "resources": ["repo:*"]},
                            {"actor": "view-bob", "roles": ["viewer"], "resources": ["repo:*"]},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            out_ok = io.StringIO()
            with mock.patch("sys.stdout", out_ok):
                rc_ok = prescan_guard.main(["--repo", str(repo), "--actor", "dev-alice", "--strict", "--json"])
            self.assertEqual(rc_ok, 0)

            err_deny = io.StringIO()
            with mock.patch("sys.stderr", err_deny):
                rc_deny = prescan_guard.main(["--repo", str(repo), "--actor", "view-bob", "--strict", "--json"])
            self.assertEqual(rc_deny, 2)
            self.assertIn("RBAC denied", err_deny.getvalue())

            err_anon = io.StringIO()
            with mock.patch("sys.stderr", err_anon):
                rc_anon = prescan_guard.main(["--repo", str(repo), "--strict", "--json"])
            self.assertEqual(rc_anon, 2)
            self.assertIn("unauthenticated", err_anon.getvalue())

    def test_installer_bundles_rbac_and_audit_modules_and_refuses_symlinks(self) -> None:
        import os
        import subprocess
        import install_prescan_guard

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "target"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            install_prescan_guard.install(repo)

            git_dir = repo / ".git"
            self.assertTrue((git_dir / "auth_rbac_guard.py").is_file())
            self.assertTrue((git_dir / "audit_trail.py").is_file())

            # Refuse symlink overwrite for auth_rbac_guard.py
            decoy = Path(td) / "decoy.py"
            decoy.write_text("# decoy\n", encoding="utf-8")
            (git_dir / "auth_rbac_guard.py").unlink()
            os.symlink(decoy, git_dir / "auth_rbac_guard.py")
            with self.assertRaisesRegex(ValueError, "symlinked RBAC module copy"):
                install_prescan_guard.install(repo)


if __name__ == "__main__":
    unittest.main()
