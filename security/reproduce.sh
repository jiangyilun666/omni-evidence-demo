#!/usr/bin/env bash
# Reproduce the local security baseline scan for this repository.
#
#   bash security/reproduce.sh --install   # install pinned tools into security/.tools, then scan
#   bash security/reproduce.sh             # scan with tools already on PATH / in security/.tools
#
# Outputs JSON + logs to security/out/ (gitignored). This is a tool run, not an audit:
# see SECURITY-REPORT.md for triage, coverage and limitations.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

if [ "${1:-}" = "--install" ]; then
  bash "$ROOT/security/install-tools.sh" || { echo "tool install failed" >&2; exit 2; }
fi

TOOLS="$ROOT/security/.tools"
export PATH="$TOOLS/bin:$TOOLS/venv/bin:$PATH"
OUT="$ROOT/security/out"
mkdir -p "$OUT"
rm -f "$OUT"/*.json "$OUT"/*.log "$OUT"/status.txt "$OUT"/meta.txt "$OUT"/files.txt 2>/dev/null || true
STATUS="$OUT/status.txt"
: > "$STATUS"

need() { if ! command -v "$1" >/dev/null 2>&1; then echo "missing tool: $1 (run with --install on Linux x86_64, or install manually)" >&2; exit 2; fi; }
need semgrep
need gitleaks
need trivy
need osv-scanner

echo "== semgrep (p/security-audit) ==" >&2
semgrep scan --config p/security-audit --metrics off --disable-version-check \
  --json --output "$OUT/semgrep.json" --quiet \
  --exclude node_modules --exclude .git --exclude screenshots --exclude assets \
  --exclude dist --exclude build --exclude '*.lock' . > "$OUT/semgrep.log" 2>&1
echo "semgrep exit=$?" >> "$STATUS"

echo "== gitleaks (full history, redacted) ==" >&2
gitleaks detect --source . --redact --no-banner --report-format json \
  --report-path "$OUT/gitleaks.json" > "$OUT/gitleaks.log" 2>&1
rc=$?
if [ ! -s "$OUT/gitleaks.json" ]; then
  gitleaks git --no-banner --redact --report-format json --report-path "$OUT/gitleaks.json" . >> "$OUT/gitleaks.log" 2>&1
  rc=$?
fi
echo "gitleaks exit=$rc" >> "$STATUS"

echo "== trivy (vuln + misconfig) ==" >&2
trivy fs --quiet --format json --output "$OUT/trivy.json" --scanners vuln,misconfig \
  --skip-dirs node_modules --skip-dirs .git --skip-dirs screenshots --skip-dirs assets \
  --skip-dirs dist --skip-dirs build --skip-dirs .venv --skip-dirs security/out --skip-dirs security/.tools \
  --timeout 15m . > "$OUT/trivy.log" 2>&1
echo "trivy exit=$?" >> "$STATUS"

echo "== osv-scanner (lockfiles/manifests) ==" >&2
osv-scanner scan source -r . --format json --output-file "$OUT/osv.json" > "$OUT/osv.log" 2>&1
echo "osv-scanner exit=$?" >> "$STATUS"

if [ -f pyproject.toml ] && command -v python3 >/dev/null 2>&1; then
  echo "== pip-audit (isolated venv) ==" >&2
  venv="$OUT/.projvenv"
  python3 -m venv "$venv" > "$OUT/pip-audit.log" 2>&1
  "$venv/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade pip >> "$OUT/pip-audit.log" 2>&1
  "$venv/bin/python" -m pip install --quiet --disable-pip-version-check "pip-audit==2.10.1" >> "$OUT/pip-audit.log" 2>&1
  "$venv/bin/python" -m pip install --quiet --disable-pip-version-check . >> "$OUT/pip-audit.log" 2>&1
  "$venv/bin/pip-audit" --format json --output "$OUT/pip-audit.json" >> "$OUT/pip-audit.log" 2>&1
  echo "pip-audit exit=$?" >> "$STATUS"
  rm -rf "$venv"
fi

{
  echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "semgrep=$(semgrep --version 2>/dev/null | head -1)"
  echo "gitleaks=$(gitleaks version 2>/dev/null | head -1)"
  echo "trivy=$(trivy --version 2>/dev/null | head -1)"
  echo "osv-scanner=$(osv-scanner --version 2>/dev/null | head -1)"
  echo "pip-audit=2.10.1 (isolated venv, Python repos only)"
  echo "files=$(ls -1 "$OUT" | tr '\n' ' ')"
} > "$OUT/meta.txt"
ls -la "$OUT" > "$OUT/files.txt"
cat "$STATUS" >&2
echo "results in $OUT" >&2
