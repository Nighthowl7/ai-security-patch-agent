# Guardian: AI Security Patch Agent - Project Progress

## 0. Change Log (latest first)

### 2026-11-28 — Dashboard redesign (light theme)
- `guardian/api/static/dashboard.html` restyled from the dark slate theme to a
  white/light professional theme: white header with shield logo, AI-status pill
  and verdict badge; tab bar with icons and counts; white cards with subtle
  borders; Inter / JetBrains Mono fonts.
- Findings: summary cards (total / critical / high / medium / low), risk-score
  bar, finding title and package version shown, softer severity badges.
- SBOM shown as a table; patch diffs colour added/removed/hunk lines; audit
  events show type, timestamp, short hash and formatted payload.
- Empty states for every view; Enter key adds a repository; emojis replaced by
  inline SVG icons. React/Babel CDN versions pinned (18.3.1 / 7.24.7); JSX now
  uses `className`/`colSpan` and `createRoot`.
- Same API calls and behaviour as before; no backend changes.

### 2026-11-28 — Dashboard moved to a static file
- The dashboard HTML (React + Tailwind SPA) now lives in
  `guardian/api/static/dashboard.html`. Before, it was a ~450-line inline string
  in `guardian/api/app.py`. `serve_dashboard()` reads the file on each request
  (`/` and `/dashboard`). The content is the same as the committed inline
  version, extracted with `ast` so it is byte-for-byte what was served before.
- Fixes HTTP 500 on `/`: `app.py` had already been changed to read the file,
  but the file did not exist.

### 2026-11-28 — Phase 1 of IMPROVEMENT_PLAN.txt: remove all mocks (complete)
Goal: every claim in the README is true; no mock AI, no hard-coded exploit data.
Decisions: DeepSeek + Gemini supported; the configured `.env` uses **Gemini only**
(`gemini-3.5-flash`, thinking level `low`) because the DeepSeek account has no
balance (HTTP 402) and `gemini-2.5-flash` is closed to new users (HTTP 404).
With no API key, Guardian still produces rule-based dependency fixes and marks
AI steps as not performed. AI tests run against the real API only when
`GUARDIAN_LIVE_TESTS=1`.

**1.1 Rule-based dependency fixes** — new `guardian/remediation/`:
- `dependency_fixer.py`: raises a package to the lowest version that fixes every
  reported CVE (from the scanners' `fixed_version`), in `requirements*.txt` /
  `constraints*.txt`, `pyproject.toml` (PEP 621 + Poetry) and `package.json`.
  Keeps comments, extras, markers and CRLF/LF; pins stay pins; removes upper
  bounds that exclude the fix (with a warning); adds a `pkg>=X` line for indirect
  PyPI dependencies; refuses hash-pinned files and indirect npm dependencies
  with a reason; warns on major-version jumps and stale lock files.
- `diff.py`: `make_unified_diff`, hunk-aware `parse_diff_paths`,
  `match_line_endings` (AI LF diffs → CRLF files), `has_binary_patch`.
- `guardian/core/repo_files.py`: shared Git file listing (used by the scanner
  runner and the fixer).

**1.2 Real AI, no mock** — `guardian/agents/llm_service.py` rewritten:
- Mock mode and canned answers removed. Every reply is validated against a
  Pydantic schema (`InvestigatorReply`, `VerifierReply`, `CodeFixReply` in
  `agents/state.py`); invalid replies are retried with the validation error;
  rate limits/server errors retried with backoff; auth/model errors fail fast.
  If all providers fail → `LLMError`, and the case is marked `FAILED` with the error.
- Real token counts from responses (Gemini total includes thinking tokens);
  per-run token budget; Gemini key sent in a header, not the URL; Gemini
  thinking level configurable and dropped automatically if a model rejects it;
  optional `endpoints=` URL override.
- Agent pipeline (`agents/graph.py`, `nodes/*`): cases are `dependency` or `code`.
  AI on: Investigator → Verifier → Fixer → Gatekeeper. AI off: Fixer →
  Gatekeeper (dependency cases fixed by rules; code cases `SKIPPED`). New case
  statuses `NO_FIX_AVAILABLE`, `SKIPPED`, `FAILED` with `status_reason`. Patches
  record `generated_by` (`rules` / `ai:gemini:<model>`) and `ai_reviewed`. Only
  AI-written code patches are retried after a Gatekeeper rejection. Recursion
  limit scales with the number of findings.
- API: `POST /api/agents/run?use_ai=true|false` (replaces `mock_llm`), returns
  cases/status/reasons, Gatekeeper results, evidence, model and tokens. New
  `GET /api/ai/status` (providers and models, never keys).
- Dashboard: AI provider label, "Use AI" switch, case table with status and
  reason, patch cards showing author, AI review, Gatekeeper result and warnings.
- CLI: `--mock-llm` (always on) replaced by `--no-ai`; prints case statuses.
- Verified against the real Gemini API: full pipeline, 6 calls, 0 failures,
  ~4,800 tokens, 55 s; both patches passed the Gatekeeper.

**1.3 Gatekeeper reads the diff itself** — `nodes/gatekeeper.py` rewritten:
paths come from the diff headers and must equal `modified_files` exactly;
rejects absolute paths, `..`, paths resolving outside the repo, protected files
(`.env*` except `.env.example`, `credentials.json`, `guardian.db*`, `.git/`,
deploy/release workflows), binary patches and missing files; dry-runs the patch
with `patch --binary --dry-run -p1`.

**1.4 Real exploit data** — new `guardian/risk/threat_intel.py`: downloads the
CISA KEV feed and FIRST EPSS scores, caches them in new SQLite tables
(`kev_entries`, `epss_scores`, `threat_intel_meta`) for 24 h, reports each
source as live / cached / stale / partial / unavailable. The fixed KEV/EPSS
lists in `risk/engine.py` are deleted; unknown EPSS adds 0 (was an assumed
0.05). `ScanReport.threat_intel` and the HTML report show the data source;
KEV shows "Unknown" when unavailable. Real data showed the old list was wrong:
CVE-2020-14343 (PyYAML) is **not** on KEV and its EPSS is 0.062, not 0.88.

**1.5 Thresholds** read from `GUARDIAN_BLOCK_THRESHOLD` / `GUARDIAN_REVIEW_THRESHOLD`.

**1.6 Documentation**: README rewritten (no "enterprise-grade"; real
configuration, AI behaviour, live tests, limitations). `PROJECT_EXPLAINED.txt`
and `CODEBASE_EXPLAINED.txt` rewritten for the new code.

**Bugs found and fixed along the way**
- Sandbox wrote the patch file in text mode, so on Windows `patch` converted
  CRLF files to LF; now written as bytes and applied with `patch --binary`.
  Sandbox errors now include `patch`'s stdout (it was empty before).
- OSV/Grype `fixed_version` is taken as given; the fixer ignores fixed versions
  that are not newer than the installed one instead of "downgrading".

**Tests**: `tests/conftest.py` blanks AI keys and sets threat intel offline for
normal runs (Guardian's real no-key/offline modes); `@pytest.mark.live` tests
run with `GUARDIAN_LIVE_TESTS=1`. New `tests/test_remediation.py` (13),
`tests/test_llm_service.py` (10); new Gatekeeper attack tests, rule-based and
AI-failure pipeline tests, threat-intel cache/unavailable tests; e2e/API/risk
tests updated to stop expecting the old fake KEV data.

**Dependencies**: `python-dotenv`, `packaging` added to `requirements.txt`.

Setup steps done earlier today:
- **API keys via `.env`**: `guardian/core/config.py` now loads `.env` from the
  project root or current directory (real environment variables win). Added
  `.env.example` with every setting name. `.gitignore` now ignores `.env` /
  `.env.*` (but not `.env.example`). New dependency: `python-dotenv`.
- **Thresholds are read from the environment**: `GUARDIAN_BLOCK_THRESHOLD` and
  `GUARDIAN_REVIEW_THRESHOLD` were documented but ignored; now read (plan 1.5).
- **New settings**: `GUARDIAN_THREAT_INTEL` (`online`/`offline`), LLM timeout and
  attempts, `GUARDIAN_GEMINI_THINKING_LEVEL`. Default Gemini model changed from
  the retired `gemini-1.5-pro` to `gemini-3.5-flash` (configurable via
  `GUARDIAN_FALLBACK_MODEL`).
- **New error types**: `LLMError`, `RemediationError` in `guardian/core/errors.py`.

### 2026-11-28 — Scanning accuracy
- **Skip files Git ignores** (`guardian/scanners/runner.py`): scans now run on a
  temporary copy containing only `git ls-files --cached --others
  --exclude-standard` files, so `.venv`, `node_modules`, build output etc. are
  not scanned. Git runs with `core.fsmonitor=false` so a repository's own Git
  config cannot execute a command. Symlinks and paths resolving outside the repo
  are skipped. Non-Git folders are scanned in place. The temp copy is deleted
  afterwards, with retries for Windows folder locks.
- **De-duplicate findings across files**: the same CVE in the same package
  version is now one finding; all file paths are kept in `evidence["locations"]`.
  Workflow/code findings stay separate per line.
- Effect on this repository: 51 findings → 31 (de-duplication) → 11 (ignored
  files skipped).

### 2026-11-28 — Pre-existing bugs fixed
- **`completed_at` was always empty**, and `started_at` was set when the report
  object was built rather than when the scan began. Both are now correct.
- **Critical findings could be ALLOW** when their score was below 35 (e.g.
  transitive). Policy now always gives CRITICAL at least REVIEW unless FIXED
  (`guardian/risk/policy.py`).
- **Tests wrote into the real `guardian.db`**: `tests/conftest.py` now points
  `GUARDIAN_DB_PATH` at a temporary database before any Guardian import.

### 2026-11-28 — Windows test failures fixed
- **SQLite connections were never closed** (`with conn:` only commits), which
  locked database files on Windows. `DatabaseManager.get_connection()` now
  returns a connection that also closes at the end of the `with` block.
- **Sandbox tests crashed on Windows**: the stripped sandbox environment lacked
  `SYSTEMROOT`, so Winsock (and therefore pytest/asyncio) failed to load.
  `SYSTEMROOT` is now passed through on Windows only (not a secret).

### 2026-11-28 — Repository deletion
- New `DELETE /api/repositories/{repo_id}`: removes the repository and (via
  foreign-key cascade) its scans, findings, patches, approvals and validation
  results, plus its cache entries and in-memory state. For GITHUB/ZIP repos it
  also deletes Guardian's clone, only if it is directly inside
  `GUARDIAN_WORKDIR`; LOCAL folders are never touched. Records a
  `REPOSITORY_DELETED` audit event; audit history is kept.
- Dashboard: **Delete** button with confirmation on each repository.
- Cleaned the local database: 16 stale repositories (duplicate clones, test
  leftovers) and their 7 downloaded copies removed.

### 2026-11-28 — Documentation
- Added `PROJECT_EXPLAINED.txt` (what Guardian does, plain English),
  `CODEBASE_EXPLAINED.txt` (file-by-file guide) and `IMPROVEMENT_PLAN.txt`
  (six-phase plan). These describe the code as it actually behaves, including
  limitations.

Test suite after these changes (before Phase 1): **32 passed**.

---

## 1. Completed Features

### Step 1: Repository Ingestion, Scanners & Contextual Risk Engine
- **Safe Repository Ingestion**:
  - Ingestion from GitHub URL (safe shallow clone without code execution), Local Git Repository, and ZIP upload.
  - Strict path traversal defenses (Zip Slip detection) preventing extraction outside target directory.
  - Commit SHA resolution: head commit SHA and base commit SHA for differential analysis.
  - Safe local git fallback initialization without repository code execution.
- **Security & SBOM Scanners**:
  - **Syft**: CycloneDX SBOM generator with offline fallback cataloger for Python (`requirements.txt`, `pyproject.toml`) and Node (`package.json`).
  - **OSV-Scanner**: Open-source vulnerability scanning with offline signature heuristics for high-profile vulnerabilities.
  - **Grype**: Vulnerability detector mapping CVSS and fixed versions.
  - **zizmor**: GitHub Actions workflow security checks (detecting script injection, unpinned actions, `pull_request_target` abuse).
  - Modular runner with graceful missing-tool degradation, deduplication, and diff classification (INTRODUCED, EXISTING, FIXED).
- **Contextual Risk Engine & Policy Engine**:
  - Contextual score (0.0 to 100.0) based on base severity / CVSS, CISA Known Exploited Vulnerability (KEV) status, Exploit Prediction Scoring System (EPSS), dependency exposure (direct, transitive, dev), and static import/usage evidence in code.
  - Deterministic policy verdicts: `BLOCK`, `REVIEW`, `ALLOW`.

### Step 2: LangGraph Agent Workflow
- **Roles**:
  - **Lead**: Rule-based deterministic coordinator (groups findings into component cases, prioritizes by risk, tracks workflow without LLM).
  - **Investigator**: AI investigation agent (inspects snippets safely, determines root cause, tests strongest benign alternative, no repository code execution).
  - **Verifier**: Independent AI reviewer (challenges investigator claims, checks relevance, scores evidence quality).
  - **Fixer**: Minimal patch generation agent (generates unified diff, calculates SHA-256 patch hash, strictly sets `verified=False`).
  - **Gatekeeper**: Deterministic code validation (enforces non-empty diff, unified diff syntax, scope confinement, prevents tampering with security configs, verifies file existence and SHA integrity).
- **LangGraph Architecture**:
  - Typed state (`AgentWorkflowState`, `CaseItem`, `InvestigationEvidence`, `VerificationReport`, `PatchProposal`, `GatekeeperResult`).
  - Conditional edge routing, retry limits (`max_retries=2`), token tracking, and configurable LLM service (DeepSeek primary, Gemini fallback, deterministic offline mock).

### Step 3: Human Approval & Isolated Validation
- **Human Approval System**:
  - Strict binding to repository identity, base commit SHA, head commit SHA, patch SHA-256, policy version, and validation profile.
  - Lifecycle: `create_request`, `approve`, `reject`, `accept_risk`, `revoke`, `expire`.
  - Cryptographic invalidation if patch changes or approval expires.
- **Isolated Validation & Verification Gate**:
  - `SandboxRunner`: isolated workspace execution, non-root user, network blocked during candidate test execution, memory/cpu limits.
  - Runs baseline vs candidate validation (unit tests and build).
  - `DeterministicVerificationGate`: checks approval validity first (blocks execution if expired or invalid), compares test outcomes, reruns candidate security scan to verify vulnerability elimination, records SBOM changes, and explicitly separates test status from security fix verification.

### Step 4: FastAPI, Dashboard & Developer Integrations
- **FastAPI REST API**:
  - Complete endpoints for repository management, scan execution, finding filtering, agent pipeline runs, approvals, verification gate, audit log, and JSON/HTML report downloads.
- **Interactive React Security Dashboard**:
  - Responsive single-page application served at `/` and `/dashboard`.
  - Views for Repositories, Findings (severity/status filters, risk meters, KEV indicators), SBOM, Agent Cases & Patches (with diff viewer), and Audit events.
- **Developer Integrations**:
  - GitHub PR comment generation (formatted markdown with badges, findings summary, patch preview, verification status).
  - GitHub status checks (`guardian/security-gate`).
  - Strict policy: Never automatically merges or deploys patches.

### Step 5: Persistence, Audit, Integration & Production Hardening
- **SQLite Persistence**:
  - Schema with WAL mode (`PRAGMA journal_mode=WAL;`) and foreign keys for repositories, scans, findings, evidence packets, agent states, patches, approvals, validation results, and cache records.
- **Tamper-Evident Audit Ledger**:
  - Cryptographic hash-chaining (`SHA256(prev_hash | event_type | timestamp | payload)`).
  - Built-in verification method `verify_chain_integrity()` detecting any direct database record tampering.
- **Cache & Token Budget**:
  - SHA-bound caching preventing cross-commit cache pollution.
  - Run-level token budget enforcement.
- **Production Readiness**:
  - Production `Dockerfile` with non-root user `guardian` (UID 1000) and health check.
  - `docker-compose.yml` with memory/CPU limits and persistence volume.
  - CI/CD workflow `.github/workflows/ci.yml`.
  - Online database backup script `scripts/backup_db.py`.

---

## 2. Files Created or Modified

| File Path | Description |
|---|---|
| `guardian/__init__.py` | Package version and metadata |
| `guardian/core/config.py` | Configuration settings, thresholds, model configs |
| `guardian/core/errors.py` | Structured domain exceptions |
| `guardian/core/models.py` | Unified finding schema, repository info, SBOM, policy models |
| `guardian/ingestion/repository.py` | Safe Git & ZIP repository ingestion, SHA resolution, Zip Slip checks |
| `guardian/scanners/base.py` | Base scanner abstract class |
| `guardian/scanners/syft.py` | Syft SBOM scanner and manifest parser |
| `guardian/scanners/osv.py` | OSV vulnerability scanner and signature heuristics |
| `guardian/scanners/grype.py` | Grype scanner integration and CVSS mapping |
| `guardian/scanners/zizmor.py` | zizmor GitHub Actions workflow security scanner |
| `guardian/scanners/runner.py` | Orchestration, deduplication, static usage analysis, diff classification |
| `guardian/risk/engine.py` | Contextual risk engine (CVSS, KEV, EPSS, exposure, static usage) |
| `guardian/risk/policy.py` | Policy engine verdicts (BLOCK, REVIEW, ALLOW) |
| `guardian/agents/state.py` | Typed LangGraph state definitions |
| `guardian/agents/llm_service.py` | Multi-model LLM service (DeepSeek, Gemini, deterministic mock) |
| `guardian/agents/nodes/lead.py` | Rule-based lead coordinator |
| `guardian/agents/nodes/investigator.py` | Safe AI investigation node |
| `guardian/agents/nodes/verifier.py` | Independent AI verification reviewer |
| `guardian/agents/nodes/fixer.py` | Minimal patch proposal agent |
| `guardian/agents/nodes/gatekeeper.py` | Deterministic code validation gatekeeper |
| `guardian/agents/graph.py` | LangGraph compiled workflow |
| `guardian/validation/approval.py` | Cryptographically bound human approval service |
| `guardian/validation/sandbox.py` | Isolated baseline/candidate sandbox runner |
| `guardian/validation/gate.py` | Deterministic verification gate |
| `guardian/integrations/github.py` | GitHub PR comment and status check generation |
| `guardian/integrations/reports.py` | Standalone HTML and JSON report generator |
| `guardian/persistence/database.py` | SQLite schema and connection manager (WAL mode) |
| `guardian/persistence/repository_store.py` | Entity persistence store |
| `guardian/persistence/audit.py` | Tamper-evident hash-chained audit logger |
| `guardian/persistence/cache.py` | SHA-bound cache and token budget manager |
| `guardian/api/app.py` | FastAPI application and embedded React dashboard |
| `guardian/cli.py` | Unified CLI interface |
| `scripts/backup_db.py` | SQLite online backup utility |
| `Dockerfile` | Production container definition |
| `docker-compose.yml` | Multi-container compose definition |
| `.github/workflows/ci.yml` | GitHub Actions CI workflow |
| `requirements.txt` | Core package dependencies |
| `tests/conftest.py` | Shared pytest fixtures |
| `tests/test_ingestion.py` | Repository ingestion and Zip Slip tests |
| `tests/test_scanners.py` | Scanner and diff classification tests |
| `tests/test_risk_and_policy.py` | Contextual risk score and policy tests |
| `tests/test_langgraph_agents.py` | Multi-role LangGraph agent tests |
| `tests/test_approval_and_validation.py` | Approval lifecycle and verification gate tests |
| `tests/test_api_and_dashboard.py` | FastAPI endpoints and dashboard tests |
| `tests/test_persistence_and_audit.py` | Persistence, tampering detection, and budget tests |
| `tests/test_end_to_end.py` | Complete end-to-end integration test |

---

## 3. Architecture Decisions
1. **Deterministic Rule Coordination**: Lead and Gatekeeper nodes use deterministic Python logic rather than LLMs to guarantee policy enforcement, eliminate non-deterministic hallucinations, and prevent prompt injection overrides.
2. **Read-Only Static Analysis**: The Investigator reads files via confined path resolution without ever executing arbitrary code from untrusted repositories.
3. **Cryptographic Binding for Approvals**: Approvals are bound to both commit SHAs and patch SHA-256. If a patch is modified or re-generated, previous approval is invalidated immediately.
4. **Verification Separation**: Test suite success is distinct from security fix verification. Candidate source is rescanned independently to confirm vulnerability elimination.
5. **Hash-Chained Audit Ledger**: Every major lifecycle action is recorded in a cryptographic hash chain to detect manual database tampering.
6. **Graceful Scanner Fallbacks**: Native CLI binaries (Syft, OSV, Grype, zizmor) are used when installed; otherwise, built-in offline parsers extract packages, inspect GitHub workflows, and detect known vulnerable signatures without failing.

---

## 4. Dependencies Installed
- `fastapi` & `uvicorn`: REST API and dashboard serving
- `pydantic`: Schema validation and serialization
- `langgraph` & `langchain-core`: Agent workflow graph
- `requests` & `httpx`: HTTP clients for LLM calls and API testing
- `pytest`: Automated testing framework

---

## 5. Commands to Run
```bash
# Activate virtual environment
source .venv/bin/activate

# Run full test suite
PYTHONPATH=. pytest tests/ -v

# Run security scan via CLI
python3 -m guardian.cli scan --repo . --format text

# Launch API server and React dashboard
python3 -m guardian.cli server --port 8000
# Open http://localhost:8000/ in browser

# Run database backup
python3 scripts/backup_db.py --source guardian.db --dest backups
```

---

## 6. Test Results
- **2026-11-28 (after Phase 1)**: **67 passed, 2 skipped** (the 2 `live` tests, which need `GUARDIAN_LIVE_TESTS=1`) in ~2 min 20 s on Windows / Python 3.13. The real `guardian.db` is untouched by the suite. The real AI pipeline was verified separately against Gemini (6 calls, 0 failures).
- Earlier: 22 passed (~6.5 s) at commit 537e566; CI matrix Python 3.10–3.12 (not re-run since these changes).
- **Coverage**:
  - `test_ingestion.py`: Ingestion, local/zip/github, Zip Slip defense, workspace removal safety.
  - `test_scanners.py`: SBOM generation, OSV scanning, zizmor checks, diff classification, de-duplication, ignored-file skipping.
  - `test_risk_and_policy.py`: Risk scoring, policy verdicts, cached/unavailable threat intel, live KEV/EPSS download (live).
  - `test_remediation.py`: Rule-based dependency fixes, no-fix reasons, diff parsing, line endings, patch application.
  - `test_llm_service.py`: No-provider errors, reply validation, unreachable provider, token budget.
  - `test_langgraph_agents.py`: Lead grouping, Gatekeeper rules and attack attempts, rule-based pipeline, AI failure reporting, real AI pipeline (live).
  - `test_approval_and_validation.py`: Approval lifecycle, hash binding, expiration, revocation.
  - `test_api_and_dashboard.py`: All FastAPI endpoints, HTML/JSON reports, PR comments.
  - `test_persistence_and_audit.py`: SQLite WAL mode, audit chain verification, tamper detection, token budgets.
  - `test_end_to_end.py`: Complete multi-step integration across all 5 milestones.

---

## 7. Known Bugs & Limitations (as of 2026-11-28, after Phase 1)
- **Sandbox not isolated by default**: without `GUARDIAN_USE_DOCKER=true` and a running Docker daemon, repository tests run on the host (stripped environment, but host file system and network).
- **No authentication** on the API; the approver ID is free text.
- **In-memory state**: approvals and agent results are lost on restart; GET scan/report routes read memory only.
- **AI content is not fact-checked**: the Gatekeeper validates structure and scope, not correctness (e.g. an AI-pinned action SHA is not verified to exist).
- **AI latency**: each Gemini step takes ~5–45 s; large repositories take minutes.
- **DeepSeek** is supported in code but not usable with the current account (no balance).
- Indirect npm dependencies are not fixed automatically; lock files are flagged, not regenerated.
- Scanner fallbacks (when Syft/Grype/OSV-Scanner are not installed) find far fewer issues.
- HTML report does not HTML-escape finding text.
- `cache.get_cached_scan` and `check_and_update_budget` are unused.

---

## 8. Next Milestones & Improvements
See `IMPROVEMENT_PLAN.txt`. Next is **Phase 2** (authentication and roles, Docker sandbox by default, persist approvals/agent state, background scan jobs, harden all Git calls, run Guardian on itself), then **Phase 3** (benchmark set and evaluation script with measured precision/recall and patch success rates).
