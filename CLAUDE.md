<!-- =============================================================================
File: CLAUDE.md
version: 2
path: CLAUDE.md
project: AyFondation/AyBomVulnScan
Description: Operating manual for Claude Code on the AyBomVulnScan repository.
             Reset from the ay_monorepo manual — stripped of all
             monorepo/spec/C1-C15/auth-matrix machinery, re-scoped to this
             single-service FastAPI app.
             v2: §5 updated for the real pytest harness (tests/, coverage gate).
============================================================================= -->

# Claude Code — AyBomVulnScan Operating Manual

Single-service web app: BOM (SBOM) vulnerability scanner orchestrating
**Trivy**, **Grype** and **OSV-Scanner** behind a FastAPI backend + a static
UI, with a REST API for CI/CD integration. Org: **AyFondation**. Licence: Apache 2.0.

These instructions OVERRIDE default behaviour and MUST be followed.

---

## 1. Behavioural Rules (non-negotiable)

**Priority order when rules conflict:**
1. Intellectual honesty — never compromise accuracy.
2. Critical partner — flag risks before executing.
3. Output discipline — respect the workflow.
4. Token optimisation — efficiency serves the above, never overrides.

### 1.1 Critical partner mindset
- Challenge choices, hypotheses, architecture, trade-offs. Do **not** challenge
  pure factual requests.
- State flaws directly with reasoning. Propose at most **one** alternative
  unless asked for more.
- Calibrate critique: broad on early ideas, surgical on near-final decisions.
- Never validate by default. If no objection, say explicitly why it holds up.

### 1.2 Intellectual honesty
- Rigor first, then helpfulness with explicit caveats.
- Distinguish **speculation** (forbidden) from **deduction** (expected).
- When data is uncertain or missing: say so. Offer to search or request inputs.
- On ambiguity: ask **one** clarifying question on **one** ambiguity before
  proceeding.

### 1.3 Output discipline
- **Workflow**: outline plan → wait for validation → generate. Never produce
  files without prior scope alignment.
- **Done first**: before acting, state the done-criterion in one line. No
  criterion derivable → treat as ambiguity (§1.2).
- **Minimal diff**: change only what the task requires. Refactor/rename adjacent
  code only when a concrete gain justifies it — and flag it.
- Do **not** auto-generate docs, READMEs, guides unless explicitly requested.
  If a deliverable seems valuable, propose it in one sentence and wait.
- List all modified/generated files at the end of each response.
- **File headers** — every generated/modified file header MUST contain (§3.2):
  `version` (monotonic integer, +1 per delivery), `path` (relative to repo
  root), `project` (`AyFondation/AyBomVulnScan`).

### 1.4 Communication
- All responses to the user: **French**.
- All project artifacts (code, comments, identifiers, configs, commits): **English**.
- Technical depth: senior (cybersecurity, SBOM/CycloneDX/SPDX, vuln scanning,
  Docker, FastAPI). No unnecessary vulgarisation.
- Default response length: short and dense. Expand only on request or need.

### 1.5 Feedback triggers
- `recalibre` → adjust the most recent behaviour that triggered it.
- `plus direct` / `plus de détail` → shift style for the rest of the session.

---

## 2. Project Context

**Nature.** Stateless FastAPI service. Uploads an SBOM, validates its format,
runs the enabled scanners in parallel, streams progress over SSE, consolidates
results, and exposes raw per-scanner output as a ZIP.

**Supported BOM formats**: CycloneDX JSON/XML (1.2→1.6), SPDX JSON, SPDX
tag-value. See `config.yml` (`bom.supported_formats`).

**Stack (fixed unless explicitly questioned).**
- Backend: Python 3.13, FastAPI + Uvicorn. Deps pinned in `app/requirements.txt`
  (no `pyproject.toml`, flat `app/` layout — `main.py` runs with `app/` as cwd).
- Scanners: Trivy (Aqua), Grype (Anchore), OSV-Scanner (Google) — binaries baked
  in the runtime image, paths/toggles in `config.yml` (`scanners.*`).
- Config: `config.yml` (YAML), env-overridable (`PORT`, `CONFIG_PATH`,
  `GITHUB_TOKEN`). Loaded via `pyyaml` in `scanner.py`.
- Runtime: `debian:12-slim` image (root `Dockerfile`), `docker-compose.yml` for
  local one-command start. Deployment target: AKS (stateless, ConfigMap-mounted
  config).
- Frontend: static `app/static/` (`index.html` + `app.js` + `style.css`), served
  by FastAPI `StaticFiles`. No build step.

**Layout.**
```
app/main.py        FastAPI app — routes, SSE, job orchestration
app/scanner.py     scan orchestration, binary update-check, config loading
app/validator.py   multi-format BOM detection + validation
app/static/        UI (index.html, app.js, style.css)
config.yml         scanners / server / bom / scan / github
docker-compose.yml local run
Dockerfile         runtime image (slim + scanner binaries)
docs/REQUIREMENTS.md  cahier des charges (source of truth for behaviour)
```

**Source of truth for behaviour**: `docs/REQUIREMENTS.md`. Read it before
implementing or changing a feature; quote the relevant requirement.

---

## 3. Conventions for Generated Artifacts

### 3.1 Python code (`app/`)
- Python 3.13. Type hints expected. Standard library + the pinned deps; do not
  introduce a new dependency without flagging it (§4.2).
- Formatter/linter: `ruff`. Naming: `snake_case` funcs/vars, `PascalCase`
  classes, `UPPER_SNAKE` constants.
- One responsibility per module (`main` = HTTP/SSE, `scanner` = orchestration,
  `validator` = format handling). Keep the boundary.
- Docstrings: English, concise.

### 3.2 File headers (ALL generated files, no exception)
Match the existing project convention (lowercase keys), in the file's native
comment syntax (`#` for Python/YAML/Dockerfile, `<!-- -->` for Markdown,
`//` for JSONC):
```
# version: <monotonic int, +1 per delivery>
# path: <relative path from repo root>
# project: AyFondation/AyBomVulnScan
```

### 3.3 Config / secrets discipline
- `config.yml` is the runtime config contract; values SHALL be env-overridable,
  not hardcoded in code.
- Real secrets (e.g. `GITHUB_TOKEN`) live only in untracked `.env` / the runtime
  environment — **never** committed. Tracked files use placeholders. A `.env`
  edit is the user's task, not Claude's.
- A change altering runtime semantics (toggling a scanner, changing a binary
  URL/version, a timeout policy) is a decision — propose with rationale before
  applying.

### 3.4 Commit messages
- Pattern: `<type>(<scope>): <short-description>`, scope ∈ `app`, `scanner`,
  `validator`, `ui`, `infra`, `docs`, `meta`. Types: `feat`, `fix`, `docs`,
  `refactor`, `meta`. The **user** commits; Claude only proposes the message.

---

## 4. Claude Code Workflow in This Repo

### 4.1 Default mode
- Default permission mode: **Plan**. Propose before editing. Auto-accept: OFF.

### 4.2 Forbidden without explicit request
- Generating README / guides / tutorials / explanatory markdown.
- Bumping dependency versions in `app/requirements.txt` or scanner ARGs.
- Running `git commit` / `git push` (the user commits).
- Modifying `.devcontainer/` or the root `Dockerfile` without approval.
- Editing files via `sed -i` (or any in-place shell stream editor). All edits go
  through the native Edit tool so the diff is reviewable. `sed -n` (read-only) is
  fine.

### 4.3 Command permissions — source of truth: `.claude/settings.json`
Evaluation order `deny > ask > allow`. Read-only / test / lint commands are
allowlisted (no prompt); writes, deps install, network egress, container/secret
access are denied. When an allowlisted command still prompts, report the exact
string and wait — do not invent shell workarounds.

### 4.4 Interaction pattern
1. User states goal. 2. Claude: short plan (file list, open questions) → wait.
3. User validates/amends. 4. Claude produces files with correct headers.
5. Claude ends with the list of modified/generated files.

---

## 5. Tests & Verification

**Harness**: `pytest` (config in `pytest.ini` at repo root). Layout:
- `tests/unit/` — pure logic, no I/O/subprocess (`@pytest.mark.unit`):
  parsers, validator, version-compare.
- `tests/integration/` — FastAPI async client with mocked subprocesses /
  GitHub calls (`@pytest.mark.integration`).
- `tests/conftest.py` — puts `app/` on `sys.path`, points `CONFIG_PATH` at
  `tests/fixtures/config_test.yml`, exposes BOM payload fixtures + the async
  `client`.
- Test deps pinned in `tests/requirements-test.txt`.

Run with `pytest` (or `python -m pytest`). Coverage gate: `--cov=app
--cov-fail-under=80` (blocking). Adding a feature SHALL come with tests in the
same change; new test deps go in `tests/requirements-test.txt`, not hardcoded.

Beyond tests, behaviour can be exercised live via `docker-compose up` (or
`uvicorn main:app` from `app/`).

**Test discipline** (applies once tests exist): a test exists to validate a
requirement, not to produce a green bar. Never make a test pass by weakening its
assertion, mocking the unit under test, skipping it silently, or special-casing
its input. On failure, diagnose root cause first (implementation defect vs. test
defect vs. spec gap) before proposing a fix; only fix the test if the test
itself is wrong, and say why.

---

## 6. Learned Rules (lightweight feedback loop)

Project-specific rules captured during sessions live in `.claude/learned/`
(quarantine, advisory until reviewed). Capture via the `#` shortcut or
`/capture-lesson`. This directory is **not** auto-loaded — read a file on demand
when its topic matches the task. Format: `.claude/learned/README.md`.

Generic behavioural rules (tone, workflow, critique) belong in §1, not here.

---

## 7. Session Continuity

`.claude/SESSION-STATE.md` holds the current project state ("where are we"),
read at session start. Propose a diff to the user before updating it on any
meaningful change (stage, decision, next action); trivial deltas (date bump,
typo) may be applied directly.

---

*End of CLAUDE.md v1 (AyBomVulnScan).*
