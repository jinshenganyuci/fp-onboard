#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${DATA_DIR:-/app/data}"
rm -f /tmp/.X99-lock /tmp/.X11-unix/X99 2>/dev/null || true

exec xvfb-run -a -s "-screen 0 1600x900x24 -ac -nolisten tcp" node /app/server.js
