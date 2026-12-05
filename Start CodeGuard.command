#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for candidate in python3.13 python3.12 python3.11 python3; do
  if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; assert sys.version_info >= (3,11)' 2>/dev/null; then
    "$candidate" scripts/launch-browser.py "$@"
    exit $?
  fi
done
echo 'CodeGuard needs Python 3.11 or newer. Install it from https://www.python.org/downloads/ and reopen this launcher.'
read -r -p 'Press Enter to close.'
exit 1
