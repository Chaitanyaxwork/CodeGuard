#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
require_node
[[ -d "$CODEGUARD_ROOT/frontend/node_modules" ]] || fail 'Run setup-macos.sh first.'
cd "$CODEGUARD_ROOT/frontend"
exec pnpm dev
