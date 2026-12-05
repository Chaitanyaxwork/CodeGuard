#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
require_node
CODEGUARD_PYTHON="${CODEGUARD_PYTHON:-}"
if [[ -z "$CODEGUARD_PYTHON" ]]; then
  for candidate in python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; assert sys.version_info >= (3,11)' 2>/dev/null; then CODEGUARD_PYTHON="$candidate"; break; fi
  done
fi
[[ -n "$CODEGUARD_PYTHON" ]] || fail 'Install Python 3.11 or newer, or set CODEGUARD_PYTHON to its executable.'
"$CODEGUARD_PYTHON" -c 'import sys; assert sys.version_info >= (3,11)' || fail 'Python 3.11+ is required.'
[[ -d "$CODEGUARD_ROOT/.venv" ]] || "$CODEGUARD_PYTHON" -m venv "$CODEGUARD_ROOT/.venv"
require_env
"$CODEGUARD_PY" -m pip install -e "$CODEGUARD_ROOT/backend[api,bandit]"
(cd "$CODEGUARD_ROOT/frontend" && pnpm install --frozen-lockfile)
echo 'Installed. No models were downloaded. Start with: bash scripts/run-local.sh /absolute/path/to/projects'
