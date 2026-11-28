"""Deterministic fixes for vulnerable dependencies.

A dependency finding says "package P at version V has vulnerability C, fixed
in version F". Fixing that does not need AI: raise P's minimum version in the
project's manifest to the lowest version that fixes every reported
vulnerability. This module does exactly that and produces a unified diff.

Supported manifests:
  - PyPI: requirements*.txt / constraints*.txt, pyproject.toml (PEP 621 strings
    and Poetry dependency tables)
  - npm:  package.json (direct dependencies only)
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from guardian.core.errors import RemediationError
from guardian.core.models import Finding
from guardian.core.repo_files import list_repo_files
from guardian.remediation.diff import make_unified_diff

_PYPI_NAMES = {"pypi", "python"}
_NPM_NAMES = {"npm", "node", "javascript"}
_LOCK_FILES = {
    "poetry.lock": "poetry lock",
    "Pipfile.lock": "pipenv lock",
    "uv.lock": "uv lock",
    "pdm.lock": "pdm lock",
    "package-lock.json": "npm install",
    "yarn.lock": "yarn install",
    "pnpm-lock.yaml": "pnpm install",
}
_REQ_FILE = re.compile(r"(^|/)(requirements|constraints)[^/]*\.txt$", re.I)


@dataclass
class DependencyFix:
    package: str
    ecosystem: str
    current_version: Optional[str]
    target_version: str
    diff: str
    modified_files: List[str]
    explanation: str
    potential_regressions: List[str] = field(default_factory=list)
    resolved_ids: List[str] = field(default_factory=list)
    unresolved_ids: List[str] = field(default_factory=list)


def ecosystem_of(findings: List[Finding]) -> Optional[str]:
    for f in findings:
        eco = (f.ecosystem or "").lower()
        if eco in _PYPI_NAMES:
            return "PyPI"
        if eco in _NPM_NAMES:
            return "npm"
    return None


def is_dependency_case(findings: List[Finding]) -> bool:
    """A case is a dependency case when its findings name a package."""
    return any(f.package_name for f in findings)


# --- version handling -------------------------------------------------------

def _version_key(raw: str, ecosystem: str):
    raw = raw.strip().lstrip("vV=")
    if ecosystem == "PyPI":
        return Version(raw)
    # npm semver: numeric core, then release (1) sorts after pre-release (0)
    m = re.match(r"^(\d+(?:\.\d+)*)(-.+)?$", raw)
    if not m:
        raise InvalidVersion(raw)
    return (tuple(int(p) for p in m.group(1).split(".")), 0 if m.group(2) else 1)


def choose_target_version(
    findings: List[Finding], ecosystem: str
) -> Tuple[str, List[str], List[str], List[str]]:
    """Returns (target, resolved_ids, unresolved_ids, notes). The target is the
    highest of the per-vulnerability fixed versions, i.e. the lowest single
    version that fixes all of them."""
    per_vuln: Dict[str, str] = {}
    unresolved: List[str] = []
    notes: List[str] = []
    for f in findings:
        vid = f.cve_id or f.id
        if not f.fixed_version:
            if vid not in unresolved:
                unresolved.append(vid)
            continue
        try:
            fixed_key = _version_key(f.fixed_version, ecosystem)
            if f.package_version:
                current_key = _version_key(f.package_version, ecosystem)
                if fixed_key <= current_key:
                    notes.append(
                        f"{vid}: scanner reported fixed version {f.fixed_version}, which is not newer "
                        f"than the installed {f.package_version}; ignored."
                    )
                    continue
        except InvalidVersion:
            notes.append(f"{vid}: could not parse version {f.fixed_version!r}; ignored.")
            continue
        if vid not in per_vuln or fixed_key > _version_key(per_vuln[vid], ecosystem):
            per_vuln[vid] = f.fixed_version.strip().lstrip("vV=")
    for vid in per_vuln:
        if vid in unresolved:
            unresolved.remove(vid)
    if not per_vuln:
        raise RemediationError(
            "No scanner reported a fixed version newer than the installed one for: "
            + ", ".join(unresolved or [f.cve_id or f.id for f in findings])
        )
    target = max(per_vuln.values(), key=lambda v: _version_key(v, ecosystem))
    return target, sorted(per_vuln), unresolved, notes


# --- PyPI -------------------------------------------------------------------

def _rewrite_pep440_spec(specifier: SpecifierSet, target: str) -> Tuple[str, List[str]]:
    """New specifier string that requires at least ``target``. Exact pins stay
    exact pins. Upper bounds/exclusions are kept only if target satisfies them."""
    notes: List[str] = []
    specs = list(specifier)
    if any(s.operator in ("==", "===") for s in specs):
        return f"=={target}", notes
    kept = []
    for s in specs:
        if s.operator in ("<", "<=", "!="):
            if Version(target) in SpecifierSet(str(s)):
                kept.append(str(s))
            else:
                notes.append(f"Removed constraint '{s}' because it excludes the fixed version {target}.")
    return ",".join([f">={target}"] + kept), notes


def _rewrite_requirement_string(req_text: str, package: str, target: str) -> Optional[Tuple[str, List[str]]]:
    """Returns (new_text, notes) if req_text is a requirement for package."""
    try:
        req = Requirement(req_text)
    except InvalidRequirement:
        return None
    if canonicalize_name(req.name) != canonicalize_name(package) or req.url:
        return None
    spec, notes = _rewrite_pep440_spec(req.specifier, target)
    new = req.name
    if req.extras:
        new += "[" + ",".join(sorted(req.extras)) + "]"
    new += spec
    if req.marker:
        new += f"; {req.marker}"
    return new, notes


def _edit_requirements_file(text: str, package: str, target: str) -> Tuple[str, bool, List[str]]:
    lines = text.splitlines(keepends=True)
    changed = False
    notes: List[str] = []
    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        stripped = body.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        req_part, sep, comment = body.partition(" #")
        if "--hash" in req_part or req_part.rstrip().endswith("\\"):
            if _rewrite_requirement_string(req_part.split("--hash")[0].rstrip(" \\"), package, target):
                raise RemediationError(
                    f"{package} is pinned with hashes; a version change needs new hashes, "
                    "so regenerate this file with your lock tool instead."
                )
            continue
        result = _rewrite_requirement_string(req_part.strip(), package, target)
        if not result:
            continue
        new_req, req_notes = result
        indent = body[: len(body) - len(body.lstrip())]
        lines[i] = indent + new_req + ((sep + comment) if sep else "") + ending
        changed = changed or lines[i] != line
        notes.extend(req_notes)
    return "".join(lines), changed, notes


_QUOTED = re.compile(r"""(?P<q>["'])(?P<req>[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*(?:===|==|>=|<=|~=|!=|<|>)[^"'\n]*)(?P=q)""")
_POETRY_TABLE = re.compile(r"^\s*\[tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.\]]+\.dependencies)\]\s*$")
_TABLE = re.compile(r"^\s*\[")
_POETRY_ENTRY = re.compile(r"""^(?P<indent>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(?P<q>["'])(?P<spec>[^"']+)(?P=q)""")


def _rewrite_poetry_spec(spec: str, target: str) -> str:
    spec = spec.strip()
    if spec.startswith("^") or (spec.startswith("~") and not spec.startswith("~=")):
        return spec[0] + target
    if re.fullmatch(r"\d+(\.\d+)*", spec):
        return target
    if spec == "*":
        return f">={target}"
    try:
        return _rewrite_pep440_spec(SpecifierSet(spec), target)[0]
    except Exception:
        return f">={target}"


def _edit_pyproject(text: str, package: str, target: str) -> Tuple[str, bool, List[str]]:
    notes: List[str] = []
    changed = False

    def repl(m: "re.Match") -> str:
        nonlocal changed
        result = _rewrite_requirement_string(m.group("req"), package, target)
        if not result:
            return m.group(0)
        changed = True
        notes.extend(result[1])
        return m.group("q") + result[0] + m.group("q")

    text = _QUOTED.sub(repl, text)

    lines = text.splitlines(keepends=True)
    in_poetry = False
    for i, line in enumerate(lines):
        if _TABLE.match(line):
            in_poetry = bool(_POETRY_TABLE.match(line))
            continue
        if not in_poetry:
            continue
        m = _POETRY_ENTRY.match(line)
        if m and canonicalize_name(m.group("name")) == canonicalize_name(package):
            new_spec = _rewrite_poetry_spec(m.group("spec"), target)
            new_line = line[: m.start("spec")] + new_spec + line[m.end("spec"):]
            if new_line != line:
                lines[i] = new_line
                changed = True
    return "".join(lines), changed, notes


# --- npm --------------------------------------------------------------------

_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _rewrite_npm_spec(spec: str, target: str) -> Tuple[str, Optional[str]]:
    m = re.match(r"^\s*(\^|~|>=|=)?\s*v?\d", spec)
    if m and not re.search(r"\|\||\s-\s|<", spec):
        return (m.group(1) or "") + target, None
    return f"^{target}", f"Replaced the version range '{spec}' with '^{target}'."


def _edit_package_json(text: str, package: str, target: str) -> Tuple[str, bool, List[str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise RemediationError(f"package.json is not valid JSON: {e}") from e
    notes: List[str] = []
    changed = False
    for section in _NPM_SECTIONS:
        spec = (data.get(section) or {}).get(package)
        if not isinstance(spec, str):
            continue
        new_spec, note = _rewrite_npm_spec(spec, target)
        if note:
            notes.append(note)
        if section == "devDependencies":
            notes.append(f"{package} is a development dependency.")
        section_pos = text.find(f'"{section}"')
        pattern = re.compile(r'("' + re.escape(package) + r'"\s*:\s*")' + re.escape(spec) + r'"')
        m = pattern.search(text, section_pos if section_pos >= 0 else 0)
        if not m:
            raise RemediationError(f"Could not locate {package} in package.json section {section}.")
        text = text[: m.start()] + m.group(1) + new_spec + '"' + text[m.end():]
        changed = True
    return text, changed, notes


# --- entry point ------------------------------------------------------------

def plan_dependency_fix(repo_path: Path, findings: List[Finding]) -> DependencyFix:
    """Builds the patch for one package. Raises RemediationError with a reason
    when no safe automatic fix exists."""
    package = next((f.package_name for f in findings if f.package_name), None)
    if not package:
        raise RemediationError("Findings do not name a package.")
    ecosystem = ecosystem_of(findings)
    if ecosystem is None:
        ecos = sorted({f.ecosystem or "unknown" for f in findings})
        raise RemediationError(
            f"Automatic fixes support PyPI and npm packages; {package} is from {', '.join(ecos)}."
        )

    target, resolved, unresolved, notes = choose_target_version(findings, ecosystem)
    current = next((f.package_version for f in findings if f.package_version), None)

    files = list_repo_files(repo_path)
    if ecosystem == "PyPI":
        candidates = [p for p in files if _REQ_FILE.search(p) or p.endswith("pyproject.toml")]
    else:
        candidates = [p for p in files if p.endswith("package.json") and "node_modules/" not in p]
    if not candidates:
        raise RemediationError(f"No {ecosystem} manifest file found in the repository.")

    diffs: List[str] = []
    modified: List[str] = []
    for rel in sorted(candidates):
        path = repo_path / rel
        text = path.read_bytes().decode("utf-8")  # keep CRLF exactly
        if rel.endswith("package.json"):
            new_text, changed, file_notes = _edit_package_json(text, package, target)
        elif rel.endswith("pyproject.toml"):
            new_text, changed, file_notes = _edit_pyproject(text, package, target)
        else:
            new_text, changed, file_notes = _edit_requirements_file(text, package, target)
        notes.extend(file_notes)
        if changed:
            diffs.append(make_unified_diff(rel, text, new_text))
            modified.append(rel)

    indirect = False
    if not modified:
        # Not declared anywhere: an indirect (transitive) dependency.
        if ecosystem != "PyPI":
            raise RemediationError(
                f"{package} is an indirect npm dependency. Add an \"overrides\" entry for it in "
                f"package.json (minimum {target}); this is not done automatically."
            )
        req_files = [p for p in candidates if _REQ_FILE.search(p)]
        preferred = [f.file_path for f in findings if f.file_path in req_files]
        target_file = (preferred or [p for p in req_files if p.lower() == "requirements.txt"] or req_files or [None])[0]
        if target_file is None:
            raise RemediationError(
                f"{package} is an indirect dependency and there is no requirements file to add a "
                "minimum version to."
            )
        text = (repo_path / target_file).read_bytes().decode("utf-8")  # keep CRLF exactly
        newline = "\r\n" if "\r\n" in text else "\n"
        prefix = text if (not text or text.endswith(("\n", "\r"))) else text + newline
        line = f"{package}>={target}  # indirect dependency; minimum version that fixes {', '.join(resolved)}"
        diffs.append(make_unified_diff(target_file, text, prefix + line + newline))
        modified.append(target_file)
        indirect = True

    regressions: List[str] = list(dict.fromkeys(notes))
    if current:
        try:
            cur_major = _version_key(current, ecosystem)
            tgt_major = _version_key(target, ecosystem)
            cur_major = cur_major.major if isinstance(cur_major, Version) else cur_major[0][0]
            tgt_major = tgt_major.major if isinstance(tgt_major, Version) else tgt_major[0][0]
            if tgt_major > cur_major:
                regressions.append(
                    f"Major version change ({current} -> {target}) may include breaking API changes."
                )
        except InvalidVersion:
            pass
    for lock, cmd in _LOCK_FILES.items():
        if lock in files:
            regressions.append(f"{lock} was not updated; run '{cmd}' so the lock file also uses {target} or later.")

    how = "added a minimum version for this indirect dependency" if indirect else "raised the version requirement"
    explanation = (
        f"Upgrade {package} from {current or 'the installed version'} to {target} ({how}). "
        f"{target} is the lowest version that fixes {', '.join(resolved)}, according to the scanners' "
        "advisory data."
    )
    if unresolved:
        explanation += f" Not fixed by this change (no fixed version published): {', '.join(unresolved)}."

    return DependencyFix(
        package=package,
        ecosystem=ecosystem,
        current_version=current,
        target_version=target,
        diff="".join(diffs),
        modified_files=modified,
        explanation=explanation,
        potential_regressions=regressions,
        resolved_ids=resolved,
        unresolved_ids=unresolved,
    )
