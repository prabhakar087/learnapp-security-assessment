#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Lightweight local checks. Install the tools listed in README/CI before release.
if command -v terraform >/dev/null 2>&1; then
  for d in part1-cloudflare part1-cloudflare/network part3-secrets/terraform; do
    terraform -chdir="$d" fmt -check -recursive
    terraform -chdir="$d" init -backend=false -input=false
    terraform -chdir="$d" validate
  done
else
  echo "terraform not installed; Terraform validation skipped" >&2
fi
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source . --redact --no-banner
else
  echo "gitleaks not installed; secret scan skipped (required in CI)" >&2
fi
python - <<'PYCODE'
import pathlib
import yaml
for path in list(pathlib.Path(".").rglob("*.yaml")) + list(pathlib.Path(".").rglob("*.yml")):
    list(yaml.safe_load_all(path.read_text()))
print("YAML syntax checks passed")
PYCODE
if grep -nE '^\+[^+].*[[:blank:]]+$' part4-vulnscan/fixes.diff; then
  echo "Added lines in fixes.diff contain trailing whitespace" >&2
  exit 1
fi
