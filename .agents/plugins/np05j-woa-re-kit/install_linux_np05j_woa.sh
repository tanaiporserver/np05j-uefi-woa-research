#!/usr/bin/env bash
set -euo pipefail

# Cross-platform installer for np05j-woa-re-kit
# Default Linux target: /home/antigravity/np05j-woa/.agents/plugins/np05j-woa-re-kit
# Pass --global to install into ~/.gemini/config/plugins/np05j-woa-re-kit instead.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SCRIPT_DIR}/np05j-woa-re-kit"
if [ ! -f "${SRC_DIR}/plugin.json" ]; then
  if [ -f "${SCRIPT_DIR}/plugin.json" ]; then
    SRC_DIR="${SCRIPT_DIR}"
  else
    echo "[ERR] Cannot locate np05j-woa-re-kit/plugin.json" >&2
    exit 1
  fi
fi

MODE="linux-workspace"
TARGET_ROOT="/home/antigravity/np05j-woa/.agents/plugins"
if [ "${1:-}" = "--global" ]; then
  MODE="global"
  TARGET_ROOT="${HOME}/.gemini/config/plugins"
elif [ -n "${1:-}" ]; then
  TARGET_ROOT="$1"
fi

DEST_DIR="${TARGET_ROOT}/np05j-woa-re-kit"
mkdir -p "${TARGET_ROOT}"
rm -rf "${DEST_DIR}"
cp -R "${SRC_DIR}" "${DEST_DIR}"
find "${DEST_DIR}" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
chmod +x "${DEST_DIR}"/hooks/*.py "${DEST_DIR}"/mcp_server/*.py "${DEST_DIR}"/skills/*/scripts/*.py "${DEST_DIR}"/tests/*.py 2>/dev/null || true

echo "[OK] Installed np05j-woa-re-kit -> ${DEST_DIR}"

if [ "${MODE}" = "linux-workspace" ]; then
  PLUGINS_JSON="${HOME}/.gemini/config/plugins.json"
  mkdir -p "$(dirname "${PLUGINS_JSON}")"
  python3 - "${PLUGINS_JSON}" "${TARGET_ROOT}" << 'PYEOF'
import json, os, sys
cfg_path, plugin_root = sys.argv[1], sys.argv[2]
data = {}
if os.path.isfile(cfg_path):
    try:
        data = json.load(open(cfg_path, "r", encoding="utf-8"))
    except Exception:
        data = {}
entries = data.get("entries")
if not isinstance(entries, list):
    entries = []
if not any(isinstance(e, dict) and e.get("path") == plugin_root for e in entries):
    entries.append({"path": plugin_root})
data["entries"] = entries
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
print(f"[OK] Registered {plugin_root} in {cfg_path}")
PYEOF
fi

echo "[INFO] Running self-test suite..."
python3 "${DEST_DIR}/tests/test_plugin_suite.py"
