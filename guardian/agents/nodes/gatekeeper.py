"""Gatekeeper: fixed rules every patch must pass. AI output cannot override them.

Rules:
1. The patch is not empty.
2. It is a unified diff (has ---/+++ headers) and contains no binary patch.
3. The file paths are read from the diff itself, not from the proposer's
   modified_files list, and the two must match exactly.
4. Every path is relative, stays inside the repository, and is not a protected
   file (secrets, Guardian's database, deployment workflows).
5. Every file the diff modifies (as opposed to creates) exists.
6. The diff applies cleanly (dry run of the same `patch` command the sandbox uses).
7. Evidence snippets reference files that exist.
8. The head commit ID is a 40-character hex string.
"""

import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Dict, List

from guardian.agents.state import AgentWorkflowState, CaseStatus, GatekeeperResult
from guardian.remediation.diff import has_binary_patch, parse_diff_paths

PROHIBITED_FILES = {
    ".github/workflows/deploy.yml",
    ".github/workflows/release.yml",
    "guardian.db",
    ".env",
    "credentials.json",
}
_PROHIBITED_PATTERNS = (
    re.compile(r"(^|/)\.env(\..+)?$"),  # .env, .env.local, ... (but see .env.example below)
    re.compile(r"(^|/)guardian\.db(-wal|-shm)?$"),
    re.compile(r"(^|/)\.git(/|$)"),
)
_ALLOWED_DESPITE_PATTERN = {".env.example"}

RULES = [
    "rule_non_empty_patch",
    "rule_valid_diff_format",
    "rule_diff_paths_match_declared_files",
    "rule_scope_confinement",
    "rule_no_security_policy_tampering",
    "rule_modified_files_exist",
    "rule_patch_applies_cleanly",
    "rule_evidence_file_existence",
    "rule_sha_integrity",
]


def _is_prohibited(path: str) -> bool:
    if path in PROHIBITED_FILES:
        return True
    if PurePosixPath(path).name in _ALLOWED_DESPITE_PATTERN:
        return False
    return any(p.search(path) for p in _PROHIBITED_PATTERNS)


def _path_problem(path: str, repo_root: Path) -> str:
    """Returns a violation message, or '' if the path is acceptable."""
    if not path or "\x00" in path:
        return f"Patch contains an empty or invalid file path: {path!r}"
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
        return f"Patch uses an absolute path: {path}"
    if ".." in PurePosixPath(path.replace("\\", "/")).parts:
        return f"Patch attempts path traversal outside repository: {path}"
    if not (repo_root / path).resolve().is_relative_to(repo_root):
        return f"Patch attempts path traversal outside repository: {path}"
    return ""


def _new_files(diff: str) -> set:
    """Paths the diff creates (old side is /dev/null)."""
    created, lines = set(), diff.splitlines()
    for i, line in enumerate(lines[:-1]):
        if line.startswith("--- /dev/null") and lines[i + 1].startswith("+++ "):
            target = lines[i + 1][4:].split("\t")[0].strip()
            created.add(target[2:] if target.startswith("b/") else target)
    return created


def _dry_run(repo_root: Path, diff: str) -> str:
    try:
        res = subprocess.run(
            ["patch", "--binary", "--dry-run", "--batch", "-p1"],
            cwd=repo_root, input=diff.encode("utf-8"), capture_output=True, timeout=30,
        )
    except FileNotFoundError:
        return "Cannot check that the patch applies: the 'patch' program is not installed."
    except subprocess.TimeoutExpired:
        return "Patch dry run timed out."
    if res.returncode != 0:
        detail = (res.stdout + res.stderr).decode("utf-8", errors="replace").strip().splitlines()
        return "Patch does not apply cleanly: " + "; ".join(detail[-3:])
    return ""


def check_patch(patch, repo_root: Path, head_sha: str, evidence=None) -> List[str]:
    violations: List[str] = []
    diff = patch.diff_content or ""
    repo_root = repo_root.resolve()

    if not diff.strip():
        return ["Patch diff content is completely empty."]
    if "--- " not in diff or "+++ " not in diff:
        violations.append("Patch does not conform to valid unified diff format (missing ---/+++ headers).")
    if has_binary_patch(diff):
        violations.append("Binary patches are not allowed.")

    diff_paths = parse_diff_paths(diff)
    declared = [p.replace("\\", "/") for p in patch.modified_files]
    if not diff_paths and "--- " in diff:
        violations.append("Could not read any file path from the diff headers.")
    for extra in [p for p in diff_paths if p not in declared]:
        violations.append(f"Diff changes a file that is not listed in modified_files: {extra}")
    for missing in [p for p in declared if p not in diff_paths]:
        violations.append(f"modified_files lists a file the diff does not change: {missing}")

    path_ok = True
    created = _new_files(diff)
    for path in dict.fromkeys(diff_paths + declared):
        problem = _path_problem(path, repo_root)
        if problem:
            violations.append(problem)
            path_ok = False
            continue
        if _is_prohibited(path):
            violations.append(f"Patch attempts modifying sensitive or prohibited file: {path}")
            path_ok = False
        elif path in diff_paths and path not in created and not (repo_root / path).is_file():
            violations.append(f"Patch modifies a file that does not exist in the repository: {path}")
            path_ok = False

    # Only dry-run a diff whose paths are all safe and well-formed.
    if not violations and path_ok:
        problem = _dry_run(repo_root, diff)
        if problem:
            violations.append(problem)

    if evidence:
        for snip in evidence.evidence_snippets:
            rel = snip.get("file")
            if rel and not (repo_root / rel).exists():
                violations.append(f"Evidence snippet references non-existent file: {rel}")

    if len(head_sha) != 40 or not all(c in "0123456789abcdefABCDEF" for c in head_sha):
        violations.append(f"Invalid head commit SHA format: {head_sha}")
    return violations


def gatekeeper_node(state: AgentWorkflowState) -> Dict:
    logs = list(state.logs)
    if state.current_case_idx >= len(state.cases) or not state.current_patch:
        return {"logs": logs}

    case = state.cases[state.current_case_idx]
    violations = check_patch(
        state.current_patch,
        Path(state.repo_info.local_path),
        state.repo_info.head_commit_sha,
        state.current_evidence,
    )
    passed = not violations
    if passed:
        case.status = CaseStatus.GATEKEEPER_PASSED
        case.status_reason = None
        logs.append(f"Gatekeeper passed patch for {case.case_id}")
    else:
        case.status = CaseStatus.GATEKEEPER_FAILED
        case.status_reason = "Gatekeeper rejected the patch: " + "; ".join(violations)
        logs.append(f"Gatekeeper REJECTED patch for {case.case_id}: {'; '.join(violations)}")

    result = GatekeeperResult(case_id=case.case_id, passed=passed, violations=violations, rules_checked=RULES)
    gk_results = dict(state.gatekeeper_results)
    gk_results[case.case_id] = result
    return {"gatekeeper_result": result, "gatekeeper_results": gk_results, "cases": state.cases, "logs": logs}
