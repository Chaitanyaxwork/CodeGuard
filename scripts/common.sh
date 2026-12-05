#!/usr/bin/env bash
set -euo pipefail
CODEGUARD_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CODEGUARD_PY="$CODEGUARD_ROOT/.venv/bin/python"
fail() { echo "CodeGuard: $*" >&2; exit 1; }
require_env() { [[ -x "$CODEGUARD_PY" ]] || fail 'Run bash scripts/setup-macos.sh first.'; }
require_node() {
  command -v node >/dev/null || fail 'Install Node.js 22 or newer.'
  node -e 'if(Number(process.versions.node.split(".")[0])<22)process.exit(1)' || fail 'Node.js 22 or newer is required.'
  command -v pnpm >/dev/null || fail 'Install pnpm: npm install -g pnpm@11.25.0'
}
require_root() {
  [[ $# -ge 1 && -d "$1" ]] || fail 'Supply an existing authorized project directory as the first argument.'
  [[ "$1" = /* && "$1" != / ]] || fail 'Use an absolute path other than /. Avoid symlinks.'
}
