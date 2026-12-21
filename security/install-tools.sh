#!/usr/bin/env bash
# Install the pinned local security toolchain into security/.tools (Linux x86_64 only).
#   semgrep 1.190.0, pip-audit 2.10.1, gitleaks 8.30.1, osv-scanner 2.8.0, trivy 0.77.0
# Binary downloads are checked against the SHA-256 digests published in the GitHub release metadata.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="$ROOT/security/.tools"
BIN="$TOOLS/bin"
VENV="$TOOLS/venv"
OS="$(uname -s || echo unknown)"
ARCH="$(uname -m || echo unknown)"

if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
  echo "Automatic install supports Linux x86_64 only (got $OS/$ARCH)." >&2
  echo "Install the tools manually on this OS; see security/README.md." >&2
  exit 1
fi

mkdir -p "$BIN"
fetch() { # url, output, sha256
  local url="$1" out="$2" want="$3"
  curl -fsSL --retry 3 --retry-delay 2 "$url" -o "$out"
  local got
  got="$(sha256sum "$out" | awk '{print $1}')"
  if [ "$got" != "$want" ]; then
    echo "SHA-256 mismatch for $url: got $got want $want" >&2
    exit 1
  fi
}

if [ ! -x "$BIN/gitleaks" ]; then
  tmp="$(mktemp -d)"
  fetch "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz" "$tmp/gitleaks.tgz" "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
  tar -xzf "$tmp/gitleaks.tgz" -C "$tmp" gitleaks
  install -m 755 "$tmp/gitleaks" "$BIN/gitleaks"
  rm -rf "$tmp"
fi

if [ ! -x "$BIN/osv-scanner" ]; then
  fetch "https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64" "$BIN/osv-scanner" "8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494"
  chmod +x "$BIN/osv-scanner"
fi

if [ ! -x "$BIN/trivy" ]; then
  tmp="$(mktemp -d)"
  fetch "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" "$tmp/trivy.tgz" "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
  tar -xzf "$tmp/trivy.tgz" -C "$tmp" trivy
  install -m 755 "$tmp/trivy" "$BIN/trivy"
  rm -rf "$tmp"
fi

if [ ! -x "$VENV/bin/semgrep" ] || [ ! -x "$VENV/bin/pip-audit" ]; then
  python3 -m venv "$VENV"
  "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade pip
  "$VENV/bin/python" -m pip install --quiet --disable-pip-version-check "semgrep==1.190.0" "pip-audit==2.10.1"
fi

echo "Installed: semgrep 1.190.0, pip-audit 2.10.1, gitleaks 8.30.1, osv-scanner 2.8.0, trivy 0.77.0"
