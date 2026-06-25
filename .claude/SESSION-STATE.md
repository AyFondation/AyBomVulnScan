<!-- =============================================================================
File: SESSION-STATE.md
version: 1
path: .claude/SESSION-STATE.md
project: AyFondation/AyBomVulnScan
Description: Current project state. Single source of truth for "where are we".
             Updated in place; read at session start. SHALL stay <= 150 lines.
             Reset from ay_monorepo state (v69) — new project, clean slate.
============================================================================= -->

# Project State — AyBomVulnScan

**Last updated:** 2026-06-24 (config bootstrap + first pytest harness wired:
`tests/` unit+integration, `pytest.ini`, coverage gate 80%; devcontainer
Dockerfile installs app + test deps from their requirements files).

---

## 1. Current stage

**Bootstrap + test harness.** App code present (`app/main.py`, `scanner.py`,
`validator.py`, static UI), runtime image (`Dockerfile`) + `docker-compose.yml`
+ `config.yml` in place. Claude Code config reset to match the project. Pytest
harness in place (`tests/unit/` + `tests/integration/`, `pytest.ini`, 80%
coverage gate). No commit history yet. Suite not yet executed in-repo (run it in
the devcontainer / a venv with `tests/requirements-test.txt`).

---

## 2. Active decisions

- **Config governance** (2026-06-24): CLAUDE.md v1 + `.claude/settings.json` v1,
  re-scoped from the ay_monorepo manual. Slim behavioural rules + project
  context, no spec-corpus / C1-C15 / auth-matrix machinery.
- **Devcontainer** (2026-06-24): Python 3.13 + Claude Code CLI + Trivy/Grype/OSV
  binaries (latest, resolved at build via GitHub API, ARG-overridable). Python
  deps installed from `app/requirements.txt` + `tests/requirements-test.txt`;
  ruff/mypy explicit. No K8s/Node/Playwright.
- **Test harness** (2026-06-24): pytest, `--cov=app --cov-fail-under=80`
  (blocking), markers `unit`/`integration`, async FastAPI client via httpx
  ASGITransport. Deps in `tests/requirements-test.txt`.
- **File header convention**: lowercase `version:` / `path:` / `project:`
  (matches existing app files).

---

## 3. Open questions

- Test suite not yet run inside the repo (host lacks deps, `pip install`
  denied) — execute in the devcontainer to confirm green + ≥80% coverage.
- Scanner binary update-check flow (`scanner.py` + `config.yml github`) not yet
  validated end-to-end.

---

## 4. Next planned action

User-driven. Run the suite in the devcontainer; then wire CI (GitHub Actions
running `pytest`).

---

## 5. Maintenance rules

- This file SHALL stay <= 150 lines.
- Claude proposes a diff before any meaningful update (stage / decision / next
  action); trivial deltas (date, typo) may be applied directly.
