#!/bin/sh
set -eu
cd "$(git rev-parse --show-toplevel)"
scanner=$(git rev-parse --git-path sgate-tools/gitleaks)
if ! test -x "$scanner"; then scanner=gitleaks; fi
command -v "$scanner" >/dev/null || { echo "Install Gitleaks 8.24.3 or newer" >&2; exit 1; }
case "${1:---staged}" in
  --staged) mode=--staged ;;
  --all) mode='--log-opts=--all --full-history' ;;
  *) echo 'Usage: scripts/check-secrets.sh [--staged|--all]' >&2; exit 2 ;;
esac
python3 - "${1:---staged}" <<'PY'
import re, subprocess, sys
def git(*args):
    return subprocess.check_output(["git", *args])
if sys.argv[1] == "--all":
    names = git("log","--all","--full-history","--format=","--name-only","--no-renames","-z").split(b"\0")
else:
    names = git("diff","--cached","--name-only","--diff-filter=ACMRT","-z").split(b"\0")
deny = re.compile(rb"(?i)(^|/)(admin-[^/]+-users\.json|admin-[^/]+-sessions/.*|[^/]+\.token|[^/]+\.(key|p12|pfx|jks)|[^/]*key\.pem|id_(rsa|ed25519|ecdsa)|\.env(\..*)?|[^/]*-private-mesh-ca\.tar\.gz)$")
if any(deny.search(n) for n in names):
    sys.exit("Blocked credential file or private archive. Inspect the staged paths or history.")
PY
exec "$scanner" git --redact=100 --config .gitleaks.toml "$mode" .
