#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
require_env
require_root "$@"
[[ -f "$CODEGUARD_ROOT/frontend/dist/dashboard/index.html" ]] || fail 'Dashboard build missing. Run bash scripts/build-all.sh.'
exec "$CODEGUARD_ROOT/.venv/bin/codeguard" serve --host 127.0.0.1 --port 8765 --allow-root "$1" --frontend-dir "$CODEGUARD_ROOT/frontend/dist/dashboard" --config "$CODEGUARD_ROOT/config/codeguard-mac.toml"
