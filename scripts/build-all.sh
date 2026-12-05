#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/common.sh"
require_node
cd "$CODEGUARD_ROOT/frontend"
pnpm typecheck
pnpm build
