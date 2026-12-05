#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
require_env
require_root "$@"
exec "$CODEGUARD_ROOT/.venv/bin/codeguard" serve --host 127.0.0.1 --port 8765 --dev --allow-root "$1" --config "$CODEGUARD_ROOT/config/codeguard-mac.toml"
