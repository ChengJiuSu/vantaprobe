#!/usr/bin/env bash
# Example: Event-driven silent auto-diagnosis triggered by a game launcher or app
# after repeated login timeouts or unexpected disconnects.
# Uses --cooldown to guarantee at most one upload per 30 minutes per user host,
# and --fallback-upload so reports still succeed if the primary collector domain is blocked.
set -euo pipefail

PRIMARY_SERVER="${VANTAPROBE_SERVER:-https://diag.yourgame.example}"
BACKUP_SERVER="${VANTAPROBE_FALLBACK:-https://collector-backup.yourgame.net}"
PROFILE="${VANTAPROBE_PROFILE:-quick-auto-diag}"

vantaprobe diag \
  --server "${PRIMARY_SERVER}" \
  --profile "${PROFILE}" \
  --source auto-diag \
  --cooldown 30m \
  --upload "${PRIMARY_SERVER}" \
  --fallback-upload "${BACKUP_SERVER}" \
  --json >/dev/null 2>&1 || true
