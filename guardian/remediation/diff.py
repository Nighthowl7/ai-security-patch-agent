"""Building and reading unified diffs."""

import difflib
import re
from typing import List

_NO_NEWLINE = "\\ No newline at end of file\n"


def make_unified_diff(rel_path: str, old_text: str, new_text: str, context: int = 3) -> str:
    """Unified diff with a/ and b/ prefixes (applies with ``patch -p1`` or
    ``git apply``). Keeps the file's own line endings and marks a missing
    newline at end of file the way GNU diff does."""
    rel = rel_path.replace("\\", "/")
    out: List[str] = []
    for line in difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{rel}",
        tofile=f"b/{rel}",
        n=context,
    ):
        if line.endswith("\n"):
            out.append(line)
        else:
            out.append(line + "\n" + _NO_NEWLINE)
    return "".join(out)


_HEADER = re.compile(r"^(?:---|\+\+\+) (?P<path>[^\t\r\n]+)")
_GIT_META = re.compile(r"^(?:rename|copy) (?:from|to) (?P<path>[^\r\n]+)")
_HUNK = re.compile(r"^@@ -\d+(?:,(?P<old>\d+))? \+\d+(?:,(?P<new>\d+))? @@")


def parse_diff_paths(diff: str) -> List[str]:
    """Every file path a unified diff touches, from its ---/+++ headers and any
    git rename/copy lines, with a/ and b/ prefixes removed. /dev/null (file
    creation or deletion) is skipped. Order of first appearance is kept.

    Hunk bodies are skipped using the line counts in each @@ header, so a
    removed line that itself starts with "-- " is not mistaken for a header."""
    seen: List[str] = []
    old_left = new_left = 0
    for line in diff.splitlines():
        if old_left > 0 or new_left > 0:
            if line.startswith("\\"):
                continue  # "\ No newline at end of file"
            tag = line[:1]
            if tag in (" ", ""):
                old_left -= 1
                new_left -= 1
            elif tag == "-":
                old_left -= 1
            elif tag == "+":
                new_left -= 1
            else:
                old_left = new_left = 0  # malformed hunk; fall through to header parsing
            if old_left > 0 or new_left > 0 or tag in (" ", "", "-", "+"):
                continue
        hunk = _HUNK.match(line)
        if hunk:
            old_left = int(hunk.group("old") if hunk.group("old") is not None else 1)
            new_left = int(hunk.group("new") if hunk.group("new") is not None else 1)
            continue
        m = _HEADER.match(line) or _GIT_META.match(line)
        if not m:
            continue
        path = m.group("path").strip().strip('"')
        if path == "/dev/null":
            continue
        if line.startswith(("---", "+++")) and path[:2] in ("a/", "b/"):
            path = path[2:]
        if path not in seen:
            seen.append(path)
    return seen


def match_line_endings(diff: str, repo_root) -> str:
    """Rewrites hunk lines of each file section to use that file's line endings.
    AI-written diffs nearly always use LF; a CRLF file (common on Windows
    checkouts) would then fail to apply with `patch --binary`."""
    from pathlib import Path

    out: List[str] = []
    crlf = False
    old_left = new_left = 0
    for line in diff.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if old_left > 0 or new_left > 0:
            tag = body[:1]
            if body.startswith("\\"):
                out.append(body + "\n")
                continue
            if tag in (" ", "-", "+", ""):
                if tag in (" ", ""):
                    old_left, new_left = old_left - 1, new_left - 1
                elif tag == "-":
                    old_left -= 1
                else:
                    new_left -= 1
                out.append(body + ("\r\n" if crlf else "\n"))
                continue
            old_left = new_left = 0
        hunk = _HUNK.match(body)
        if hunk:
            old_left = int(hunk.group("old") if hunk.group("old") is not None else 1)
            new_left = int(hunk.group("new") if hunk.group("new") is not None else 1)
        elif body.startswith("+++ "):
            path = body[4:].split("\t")[0].strip()
            path = path[2:] if path.startswith("b/") else path
            target = Path(repo_root) / path
            try:
                crlf = target.is_file() and b"\r\n" in target.read_bytes()[:65536]
            except OSError:
                crlf = False
        out.append(body + "\n")
    return "".join(out)


def has_binary_patch(diff: str) -> bool:
    return "GIT binary patch" in diff or re.search(r"^Binary files .* differ$", diff, re.M) is not None
