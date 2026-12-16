# Game Launcher Integration Examples

VantaProbe supports two non-intrusive patterns for collecting player-side network diagnostics directly from a PC/mobile game launcher or support tool:

## Pattern 1: Silent CLI Invocation (Recommended for C++ / C# / Unity / Unreal / Electron Launchers)

Ship the single zero-CGO `vantaprobe.exe` (Windows) or `vantaprobe` (macOS/Linux) binary alongside your launcher. When a player clicks **"Diagnose Network"** (or after repeated login timeouts), spawn VantaProbe silently with `--json`, `--lang`, and `--upload`:

```bash
vantaprobe diag \
  --profile ./game-login-global.yaml \
  --lang ru \
  --out ./diag-report.json \
  --upload https://diag.yourgame.example
```

See [cli_silent/run_diag.sh](./cli_silent/run_diag.sh) for an end-to-end shell wrapper that captures the Report ID and verdict codes for your support ticket UI.

## Pattern 2: Event-Driven Silent Auto-Diagnosis (Recommended for Login Timeout / Disconnect Hooks)

Invoke VantaProbe automatically in the background when your launcher or game client detects repeated login timeouts or unexpected disconnects, using `--cooldown` (prevents upload storms) and `--fallback-upload` (resilient against primary domain blocking):

```bash
vantaprobe diag \
  --server https://diag.yourgame.example \
  --profile quick-auto-diag \
  --source auto-diag \
  --cooldown 30m \
  --upload https://diag.yourgame.example \
  --fallback-upload https://collector-backup.yourgame.net \
  --json
```

See [auto_diag.sh](./auto_diag.sh) and [configs/profiles/quick-auto-diag.yaml](../../configs/profiles/quick-auto-diag.yaml).

## Pattern 3: Direct Go Library Embedding (`pkg/probe` + `pkg/diagnose`)

Because `pkg/` has strict boundaries (zero `internal/` imports, zero CGO), Go services, helper daemons, or `gomobile` bindings can call `diagnose.Runner` directly in-process.

See [embed_go/main.go](./embed_go/main.go).
