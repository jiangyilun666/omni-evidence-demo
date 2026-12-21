# security/ — reproducible security baseline (self-assessment, not an audit)

This directory runs five free, local scanners and writes JSON/log output to `security/out/`
(gitignored). It is a **self-assessment** to catch known classes of issues and to make the
reproduction honest; it is **not** a third-party audit, penetration test, or model red-team.

## Tools (pinned)

| Tool | Version | Purpose |
| --- | --- | --- |
| semgrep | 1.190.0 | source patterns (`p/security-audit`) |
| gitleaks | 8.30.1 | secrets in full git history + working tree (redacted; reviewed allowlist in `.gitleaks.toml` where present) |
| trivy | 0.77.0 | dependency vulnerabilities + configuration misconfigurations (secrets covered by gitleaks) |
| osv-scanner | 2.8.0 | lockfile/manifest advisories via OSV.dev |
| pip-audit | 2.10.1 | Python dependencies inside an isolated venv (Python projects only) |

## Reproduce

```bash
# Linux x86_64: installs pinned tools into security/.tools (SHA-256 checked) and scans
bash security/reproduce.sh --install

# macOS / Windows / Linux: install the tools yourself (same pinned versions), then
bash security/reproduce.sh
```

CI runs the same script weekly and on push (`.github/workflows/security.yml`) and keeps raw
output as an artifact for 14 days. Results and triage are summarised in
[`SECURITY-REPORT.md`](../SECURITY-REPORT.md); the aggregate across all repositories is
[here](https://github.com/jiangyilun666/jiangyilun666/blob/main/SECURITY-REPORT.md).

## Limitations (read before quoting any number)

- No DAST, no fuzzing, no LLM/prompt-injection red-team, no manual source review in this run.
- Dependency coverage is limited by lockfiles: only `omni` has a committed lockfile; Python
  projects have only `pyproject.toml` (pip-audit audits the resolved install); several JS
  projects have no lockfile, so OSV/Trivy may find no package source. "No findings" never
  means "dependency-clean" where there is no lockfile.
- semgrep's registry ruleset and OSV/Trivy advisory DBs change over time; rerunning later can
  produce different counts. Tool versions are pinned; advisory snapshots are not.
- gitleaks history scans include test fixtures and generated artefacts. Allowlists in
  `.gitleaks.toml` (where present) are limited to reviewed, non-secret test material; never
  add a real credential to an allowlist.
- Trivy did not reproduce the pnpm advisories that OSV-Scanner found in `omni`; different
  scanners cover different lockfile formats. The OSV result is the one reported there.
- This is **not** a certification or a guarantee. See each `SECURITY.md` and the aggregate
  report for residual risks and honest boundaries.
