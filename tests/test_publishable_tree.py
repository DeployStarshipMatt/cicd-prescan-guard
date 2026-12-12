"""Every tracked file can be pushed: no line looks like a live key, test fixtures included.

Push-time secret checks (GitHub push protection and similar pre-push or publish checks) read every new
line of every commit in a push, not just the latest tree. A fake key written literally in one test can
therefore hold back that commit and every commit after it, even once a later commit removes the line.

The scanner skips `tests/` on purpose, so its own self-scan cannot catch this. These tests do. Build
key-shaped test strings at runtime instead, the way the AWS fixtures already do:
``"AKIA" + "IOSFODNN7EXAMPLE"`` or ``'-----BEGIN DSA ' + 'PRIVATE KEY-----'``.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import prescan_guard  # noqa: E402

# The scanner's own NSA-SEC-01 rule, plus token shapes it does not report but push-time checks commonly do.
KEY_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("NSA-SEC-01 secret", prescan_guard._SECRET_RE),
    ("private key PEM header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\bgh[opsur]_[A-Za-z0-9]{36}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("sk- secret key", re.compile(r"\bsk-[A-Za-z0-9]{32,}")),
)

FIX_HINT = (
    "Build fake keys at runtime, for example \"AKIA\" + \"IOSFODNN7EXAMPLE\", so no committed line looks "
    "like a live key; push-time secret checks read every commit in a push."
)


def key_shaped_lines(repo: Path) -> list[str]:
    """Return ``path:line: shape`` for each tracked line that looks like a live key. Nothing is skipped as a fixture."""
    listed = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True)
    hits: list[str] = []
    for rel in sorted(filter(None, listed.stdout.decode("utf-8", "surrogateescape").split("\0"))):
        path = repo / rel
        # A tracked symlink is pushed as its target path, not the target's contents.
        if path.is_symlink() or not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", "replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            shape = next((name for name, pattern in KEY_SHAPES if pattern.search(line)), None)
            if shape:
                hits.append(f"{rel}:{lineno}: {shape}")
    return hits


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _new_repo(tmp: str) -> Path:
    repo = Path(tmp)
    _git(repo, "init", "-q", "-b", "main")
    return repo


class TestPublishableTree(unittest.TestCase):
    def test_no_tracked_line_in_this_repository_looks_like_a_live_key(self) -> None:
        hits = key_shaped_lines(ROOT)
        self.assertEqual(hits, [], FIX_HINT)

    def test_check_reads_test_fixtures_and_reports_every_key_shape(self) -> None:
        samples = [
            "AKIA" + "Z9X8C7V6B5N4M3L2",
            "ghp" + "_" + "a" * 36,
            "github" + "_pat_" + "b" * 40,
            "sk" + "_live_" + "c" * 24,
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            "-----BEGIN " + "PRIVATE KEY-----",
            "-----BEGIN " + "SSH2 ENCRYPTED PRIVATE KEY-----",
            "gho" + "_" + "d" * 36,
            "xox" + "b-" + "1234567890-abcdef",
            "AIza" + "e" * 35,
            "sk" + "-" + "f" * 40,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            repo = _new_repo(tmp)
            fixture = repo / "tests" / "fixtures" / "keys.py"
            fixture.parent.mkdir(parents=True)
            fixture.write_text("".join(f"KEY = {value!r}\n" for value in samples), encoding="utf-8")
            _git(repo, "add", ".")
            hits = key_shaped_lines(repo)
        self.assertEqual([hit.split(": ")[0] for hit in hits], [f"tests/fixtures/keys.py:{n}" for n in range(1, len(samples) + 1)])
        self.assertIn("tests/fixtures/keys.py:1: NSA-SEC-01 secret", hits)
        self.assertIn("tests/fixtures/keys.py:7: private key PEM header", hits)
        self.assertIn("tests/fixtures/keys.py:8: GitHub token", hits)
        self.assertIn("tests/fixtures/keys.py:9: Slack token", hits)
        self.assertIn("tests/fixtures/keys.py:10: Google API key", hits)
        self.assertIn("tests/fixtures/keys.py:11: sk- secret key", hits)

    def test_runtime_joined_fakes_untracked_files_and_symlinks_are_not_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _new_repo(tmp)
            (repo / "tests").mkdir()
            (repo / "tests" / "test_ok.py").write_text(
                'FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"\n'
                "PEM = '-----BEGIN DSA ' + 'PRIVATE KEY-----'\n"
                "PATTERN = r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'\n",
                encoding="utf-8",
            )
            outside = Path(tmp).parent / f"{Path(tmp).name}-outside.txt"
            outside.write_text("AKIA" + "Z9X8C7V6B5N4M3L2" + "\n", encoding="utf-8")
            try:
                (repo / "link.txt").symlink_to(outside)
                _git(repo, "add", ".")
                (repo / "local.env").write_text("AKIA" + "Z9X8C7V6B5N4M3L2" + "\n", encoding="utf-8")
                hits = key_shaped_lines(repo)
            finally:
                outside.unlink()
        self.assertEqual(hits, [])

    def test_unreadable_bytes_do_not_crash_the_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _new_repo(tmp)
            (repo / "blob.bin").write_bytes(b"\xff\xfe\x00" + ("-----BEGIN " + "EC PRIVATE KEY-----").encode() + b"\x80\n")
            _git(repo, "add", ".")
            hits = key_shaped_lines(repo)
        self.assertEqual(hits, ["blob.bin:1: NSA-SEC-01 secret"])


if __name__ == "__main__":
    unittest.main()
