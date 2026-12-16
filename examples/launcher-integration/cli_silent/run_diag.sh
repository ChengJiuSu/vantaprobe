#!/usr/bin/env bash
set -euo pipefail

# Example non-intrusive silent invocation from a game launcher or customer support script.
# Usage: ./run_diag.sh <profile.yaml> [lang: en|zh|ru] [upload_server_url]

PROFILE="${1:-configs/profiles/game-login-global.yaml}"
LANG_CODE="${2:-en}"
UPLOAD_URL="${3:-}"
OUT_FILE="${TMPDIR:-/tmp}/vantaprobe-launcher-report.json"

CMD=(vantaprobe diag --profile "${PROFILE}" --lang "${LANG_CODE}" --out "${OUT_FILE}" --json)
if [[ -n "${UPLOAD_URL}" ]]; then
  CMD+=(--upload "${UPLOAD_URL}")
fi

# Note: vantaprobe diag returns exit code 2 when overall_status == CRITICAL (expected on broken networks).
set +e
"${CMD[@]}" > /dev/null
EXIT_CODE=$?
set -e

echo "Diagnostic complete (exit=${EXIT_CODE}). Report bundle saved to: ${OUT_FILE}"
