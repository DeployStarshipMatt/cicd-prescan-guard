#!/usr/bin/env python3
"""Static GitHub Actions workflow & YAML security scanner (Pure Python 3.11+ Stdlib).

Zero runtime dependencies. Detects unpinned third-party GitHub Actions (NSA-GHA-01),
missing or overly broad workflow permissions (NSA-GHA-02), poisoned pipeline
execution via `pull_request_target` + PR head checkout (NSA-GHA-03), and direct
untrusted GitHub event expression interpolation in `run:` blocks (NSA-GHA-04).
"""

from __future__ import annotations

import re

_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
_TOP_ON_RE = re.compile(r"^(?:on|'on'|\"on\")\s*:(.*)$")
_YAML_SEQ_ITEM_RE = re.compile(r"^-(?:\s+(.*))?$")
_YAML_MAP_KEY_RE = re.compile(r"^('[^']*'|\"[^\"]*\"|[^:\s][^:]*?)\s*:(?:\s|$)")
_YAML_SIMPLE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:(?:\s|$)")
_RUN_LINE_RE = re.compile(r"^(\s*(?:-\s+)?)(?:run|'run'|\"run\")\s*:\s*(.*)$")
_YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:\s*(?:#.*)?)?$")
_PR_HEAD_REF_RE = re.compile(r"github\.event\.pull_request\.head\.", re.I)
_UNTRUSTED_CTX_PATH_PATTERN = (
    r"\b(?:"
    r"github\.head_ref"
    r"|github\.event\.(?:issue|pull_request|comment|discussion|review|review_comment|pages|head_commit)\."
    r"(?:title|body|name|label|message|head_ref|login|user\.login|labels(?:\[[^\]]+\]|\.\*)\.name)"
    r"|github\.event\.pull_request\.head\."
    r"(?:ref|label|user\.login|repo\.(?:default_branch|full_name|name|description))"
    r"|github\.event\.head_commit\.(?:author|committer)\.(?:name|email|username)"
    r"|github\.event\.commits(?:\[[^\]]+\]|\.\*)\.(?:message|(?:author|committer)\.(?:name|email|username))"
    r"|github\.event\.pages(?:\[[^\]]+\]|\.\*)\.(?:page_name|title)"
    r"|github\.event\.workflow_run\."
    r"(?:head_branch|head_commit\.(?:message|(?:author|committer)\.(?:name|email|username))"
    r"|pull_requests(?:\[[^\]]+\]|\.\*)\.head\.(?:ref|label))"
    r")\b"
)
_UNTRUSTED_CTX_PATH_RE = re.compile(_UNTRUSTED_CTX_PATH_PATTERN, re.I)
_UNTRUSTED_CTX_RE = re.compile(
    r"\$\{\{(?:(?!\}\}).)*?" + _UNTRUSTED_CTX_PATH_PATTERN + r"(?:(?!\}\}).)*?\}\}",
    re.I,
)

_GHA04_INLINE_MESSAGE = "Untrusted GitHub event context interpolated directly in `run:`; pass via `env:` instead."
_GHA04_BLOCK_MESSAGE = "Untrusted GitHub event context interpolated inside multiline `run:` block; bind via `env:`."


def _finding(rule_id: str, severity: str, file: str, line: int, message: str) -> dict:
    """Build one report finding with deterministic key order for JSON, SARIF, and text output."""
    return {"ruleId": rule_id, "severity": severity, "file": file, "line": line, "message": message}


def _iter_yaml_chars(text: str):
    """Yield (index, char, in_quotes) while tracking YAML single/double-quoted strings."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if in_double:
            yield idx, ch, True
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            yield idx, ch, True
            if ch == "'":
                in_single = False
        elif ch == '"':
            in_double = True
            yield idx, ch, True
        elif ch == "'":
            in_single = True
            yield idx, ch, True
        else:
            yield idx, ch, False


def _strip_yaml_comment(line: str) -> str:
    for idx, ch, in_quotes in _iter_yaml_chars(line):
        if not in_quotes and ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
            return line[:idx].rstrip()
    return line.rstrip()


def _unquote_yaml_scalar(token: str) -> str:
    s = token.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def _flow_depth_delta(fragment: str, depth: int) -> int:
    for _, ch, in_quotes in _iter_yaml_chars(fragment):
        if not in_quotes:
            if ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
    return depth


def _collect_yaml_flow(lines: list[str], start_idx: int, first_fragment: str) -> tuple[str, int]:
    parts = [first_fragment]
    depth = _flow_depth_delta(first_fragment, 0)
    j = start_idx + 1
    while depth > 0 and j < len(lines):
        frag = _strip_yaml_comment(lines[j]).strip()
        if frag:
            parts.append(frag)
            depth = _flow_depth_delta(frag, depth)
        j += 1
    return " ".join(parts), j


def _split_yaml_flow_key(entry: str) -> str:
    for idx, ch, in_quotes in _iter_yaml_chars(entry):
        if not in_quotes and ch == ":":
            return entry[:idx].strip()
    return entry.strip()


def _split_yaml_flow_entries(flow_text: str) -> tuple[bool, list[str]]:
    """Split a top-level YAML flow sequence or mapping into `(is_mapping, raw_entries)`."""
    s = flow_text.strip()
    if not s or s[0] not in ("[", "{"):
        return False, []
    is_mapping = s[0] == "{"
    close_ch = "}" if is_mapping else "]"
    depth = 0
    buf: list[str] = []
    entries: list[str] = []

    for _, ch, in_quotes in _iter_yaml_chars(s):
        if in_quotes:
            if depth >= 1:
                buf.append(ch)
        elif ch in ("[", "{"):
            if depth >= 1:
                buf.append(ch)
            depth += 1
        elif ch in ("]", "}"):
            depth -= 1
            if depth == 0 and ch == close_ch:
                entries.append("".join(buf))
                buf = []
                break
            if depth >= 1:
                buf.append(ch)
            elif depth < 0:
                break
        elif ch == "," and depth == 1:
            entries.append("".join(buf))
            buf = []
        elif depth >= 1:
            buf.append(ch)

    if buf:
        entries.append("".join(buf))
    return is_mapping, entries


def _flow_contains_pr_target(flow_text: str) -> bool:
    is_mapping, entries = _split_yaml_flow_entries(flow_text)
    for entry in entries:
        item = entry.strip()
        if not item:
            continue
        candidate = _split_yaml_flow_key(item) if is_mapping else item
        if _unquote_yaml_scalar(candidate) == "pull_request_target":
            return True
    return False


def _is_yaml_doc_marker(indent: int, stripped: str) -> bool:
    return indent == 0 and (stripped in ("---", "...") or stripped.startswith(("--- ", "... ")))


def _match_inline_on_trigger(lines: list[str], idx: int, rest: str) -> tuple[int | None, int]:
    """Check an inline or next-line flow/scalar `on:` value; return `(matched_line_no, next_idx)`."""
    if rest[0] in ("[", "{"):
        flow_text, next_idx = _collect_yaml_flow(lines, idx, rest)
        return (idx + 1 if _flow_contains_pr_target(flow_text) else None), next_idx
    return (idx + 1 if _unquote_yaml_scalar(rest) == "pull_request_target" else None), idx + 1


def _match_on_block_entry(cur_stripped: str, m_seq: re.Match[str] | None) -> tuple[bool, bool]:
    """Check one sequence or mapping entry at `on:` child indent; return `(matched, expect_seq_scalar)`."""
    if m_seq:
        item = (m_seq.group(1) or "").strip()
        if not item:
            return False, True
        return _unquote_yaml_scalar(item) == "pull_request_target", False
    m_key = _YAML_MAP_KEY_RE.match(cur_stripped)
    return bool(m_key and _unquote_yaml_scalar(m_key.group(1)) == "pull_request_target"), False


def _scan_on_block(lines: list[str], start_idx: int) -> tuple[int | None, int]:
    """Scan lines belonging to a block `on:` trigger; return `(matched_line_no, next_idx)`."""
    i = start_idx
    total = len(lines)
    child_indent: int | None = None
    expect_seq_scalar = False
    while i < total:
        cur = lines[i]
        cur_stripped = _strip_yaml_comment(cur).lstrip()
        if not cur_stripped:
            i += 1
            continue
        cur_indent = len(cur) - len(cur.lstrip())
        m_seq = _YAML_SEQ_ITEM_RE.match(cur_stripped)
        if _is_yaml_doc_marker(cur_indent, cur_stripped) or (cur_indent == 0 and not m_seq):
            break
        if child_indent is None:
            child_indent = cur_indent
            if cur_stripped[0] in ("[", "{") or (not m_seq and not _YAML_MAP_KEY_RE.match(cur_stripped)):
                return _match_inline_on_trigger(lines, i, cur_stripped)
        if cur_indent < child_indent:
            break
        if cur_indent > child_indent:
            if expect_seq_scalar:
                expect_seq_scalar = False
                if _unquote_yaml_scalar(cur_stripped) == "pull_request_target":
                    return i + 1, i + 1
            i += 1
            continue
        matched, expect_seq_scalar = _match_on_block_entry(cur_stripped, m_seq)
        if matched:
            return i + 1, i + 1
        i += 1
    return None, i


def _find_pull_request_target_line(lines: list[str]) -> int | None:
    i = 0
    total = len(lines)
    while i < total:
        raw = lines[i]
        if not raw or raw[0] in (" ", "\t"):
            i += 1
            continue
        m_on = _TOP_ON_RE.match(_strip_yaml_comment(raw))
        if not m_on:
            i += 1
            continue
        rest = m_on.group(1).strip()
        matched_line, i = _match_inline_on_trigger(lines, i, rest) if rest else _scan_on_block(lines, i + 1)
        if matched_line is not None:
            return matched_line
    return None


def _scan_run_line_for_untrusted_expr(line: str, in_gha_expr: bool = False) -> tuple[bool, bool]:
    matched = False
    pos = 0
    length = len(line)
    while pos < length:
        if in_gha_expr:
            end = line.find("}}", pos)
            if end == -1:
                if _UNTRUSTED_CTX_PATH_RE.search(line[pos:]):
                    matched = True
                return matched, True
            if _UNTRUSTED_CTX_PATH_RE.search(line[pos:end]):
                matched = True
            in_gha_expr = False
            pos = end + 2
        else:
            start = line.find("${{", pos)
            if start == -1:
                return matched, False
            in_gha_expr = True
            pos = start + 3
    return matched, in_gha_expr


def _workflow_permission_findings(rel: str, full_txt: str) -> list[dict]:
    """NSA-GHA-02: the workflow has no `permissions:` block, or grants `permissions: write-all`."""
    if "permissions:" not in full_txt:
        return [
            _finding("NSA-GHA-02", "high", rel, 1, "Workflow missing explicit least-privilege `permissions:` block.")
        ]
    if re.search(r"permissions:\s*write-all\b", full_txt):
        return [
            _finding(
                "NSA-GHA-02",
                "critical",
                rel,
                1,
                "Workflow grants broad `permissions: write-all`; scope tokens strictly per job.",
            )
        ]
    return []


def _unpinned_action_finding(rel: str, idx: int, clean_line: str) -> dict | None:
    """NSA-GHA-01: a third-party `uses:` ref whose version is not a 40-character commit SHA."""
    m_use = _USES_RE.match(clean_line)
    if not m_use:
        return None
    ref = m_use.group(1)
    if ref.startswith("./") or ref.startswith("docker://") or "@" not in ref:
        return None
    action_name, tag = ref.rsplit("@", 1)
    if _SHA40_RE.match(tag):
        return None
    return _finding(
        "NSA-GHA-01",
        "high",
        rel,
        idx,
        f"Third-party action `{action_name}@{tag}` is not pinned to a 40-char commit SHA.",
    )


class _WorkflowLineScanner:
    """Walk workflow lines once, tracking `run:` values, to report NSA-GHA-01/04 and spot PR-head checkouts.

    `in_run_block` is set while lines belong to a `run:` value. `run_block_is_literal` marks a `|`/`>` block
    scalar and `run_block_is_quoted` a quoted scalar; neither has `#` comments stripped. `pending_run_scalar`
    follows a bare `run:` whose value may start on a later, deeper line. `in_gha_expr` carries an open `${{`
    across lines, and `run_indent` is the indent of the `run:` key.
    """

    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.findings: list[dict] = []
        self.checks_out_pr_head = False
        self.run_indent = 0
        self._set_run_state(in_block=False, literal=False, quoted=False, pending=False)

    def _set_run_state(self, *, in_block: bool, literal: bool, quoted: bool, pending: bool) -> None:
        self.in_run_block = in_block
        self.run_block_is_literal = literal
        self.run_block_is_quoted = quoted
        self.pending_run_scalar = pending
        self.in_gha_expr = False

    def scan(self, lines: list[str]) -> None:
        for idx, line in enumerate(lines, 1):
            self._scan_line(idx, line)

    def _scan_line(self, idx: int, line: str) -> None:
        stripped = line.lstrip()
        indent = len(line) - len(stripped)

        if self.pending_run_scalar:
            if not stripped or stripped.startswith("#"):
                return
            self._resolve_pending_scalar(stripped, indent)

        if self.in_run_block:
            if stripped and indent <= self.run_indent:
                self._set_run_state(in_block=False, literal=False, quoted=False, pending=False)
            else:
                self._scan_run_value_line(idx, line)
                return

        if stripped.startswith("#"):
            return

        clean_line = _strip_yaml_comment(line)
        if _PR_HEAD_REF_RE.search(clean_line):
            self.checks_out_pr_head = True

        unpinned = _unpinned_action_finding(self.rel, idx, clean_line)
        if unpinned is not None:
            self.findings.append(unpinned)

        m_run = _RUN_LINE_RE.match(line)
        if m_run:
            self._start_run_value(idx, m_run)

    def _resolve_pending_scalar(self, stripped: str, indent: int) -> None:
        """After a bare `run:`, a deeper line that is not a `key:` starts a plain or quoted scalar value."""
        if indent <= self.run_indent or _YAML_SIMPLE_KEY_RE.match(stripped):
            self.pending_run_scalar = False
        else:
            self._set_run_state(in_block=True, literal=False, quoted=stripped[0] in ("'", '"'), pending=False)

    def _scan_run_value_line(self, idx: int, line: str) -> None:
        keeps_hash = self.run_block_is_literal or self.run_block_is_quoted
        scan_line = line if keeps_hash else _strip_yaml_comment(line)
        if _PR_HEAD_REF_RE.search(scan_line):
            self.checks_out_pr_head = True
        matched_expr, self.in_gha_expr = _scan_run_line_for_untrusted_expr(scan_line, self.in_gha_expr)
        if matched_expr:
            self.findings.append(_finding("NSA-GHA-04", "critical", self.rel, idx, _GHA04_BLOCK_MESSAGE))

    def _start_run_value(self, idx: int, m_run: re.Match[str]) -> None:
        run_value = m_run.group(2)
        self.run_indent = len(m_run.group(1))
        if _YAML_BLOCK_SCALAR_RE.match(run_value):
            self._set_run_state(in_block=True, literal=True, quoted=False, pending=False)
            return
        run_cmd = _strip_yaml_comment(run_value).strip()
        if not run_cmd:
            self._set_run_state(in_block=False, literal=False, quoted=False, pending=True)
            return
        self._set_run_state(in_block=True, literal=False, quoted=run_cmd[0] in ("'", '"'), pending=False)
        matched_expr, self.in_gha_expr = _scan_run_line_for_untrusted_expr(run_cmd, False)
        if matched_expr:
            self.findings.append(_finding("NSA-GHA-04", "critical", self.rel, idx, _GHA04_INLINE_MESSAGE))


def scan_workflow_text(rel: str, text: str) -> list[dict]:
    """Scan a single GitHub Actions workflow YAML document for NSA-GHA-01 through NSA-GHA-04."""
    lines = text.lstrip("\ufeff").splitlines()
    findings = _workflow_permission_findings(rel, "\n".join(lines))
    pr_target_line = _find_pull_request_target_line(lines)
    line_scanner = _WorkflowLineScanner(rel)
    line_scanner.scan(lines)

    if pr_target_line is not None and line_scanner.checks_out_pr_head:
        findings.append(
            _finding(
                "NSA-GHA-03",
                "critical",
                rel,
                pr_target_line,
                "Poisoned Pipeline Execution risk: `pull_request_target` checks out untrusted PR head ref.",
            )
        )

    findings.extend(line_scanner.findings)
    return findings


_scan_workflow_file = scan_workflow_text
