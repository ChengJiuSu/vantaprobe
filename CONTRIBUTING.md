# Contributing to VantaProbe

Thank you for contributing to VantaProbe!

## Engineering Principles

1. **Pure Go / Zero CGO**: Keep `CGO_ENABLED=0` builds passing across Linux, Windows, and macOS. Isolate OS-specific socket options behind build tags (`*_linux.go`, `*_windows.go`, `*_darwin.go`, `*_other.go`).
2. **Strict Package Boundaries**:
   - `pkg/` (`pkg/model`, `pkg/probe`, `pkg/diagnose`) are public, embeddable Go libraries and **must never** import `internal/`.
   - `internal/` holds control-plane, agent, storage, GeoIP, and alerting runtime implementations.
3. **Zero-Flake Local Tests**: All unit and integration tests must run cleanly with `go test -race ./...` against pure-Go local fault simulators (`test/sim`) with zero dependency on public internet reachability or `root`/`CAP_NET_RAW`.
4. **Privacy by Default**: Never persist player auth headers (`Authorization`, `Cookie`, `Set-Cookie`, game session tokens) in diagnostic reports, and preserve client IP anonymization defaults.

## Development Workflow

```bash
# Run full test suite with race detector
go test -race -v ./...

# Static analysis
go vet ./...

# Verify cross-platform zero-CGO builds
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/vantaprobe
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/vantaprobe
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/vantaprobe
```

## Adding a New Prober or Regional Diagnostic Rule

- New probers belong under `pkg/probe/<protocol>/` implementing `probe.Prober`, registered in `pkg/probe/builtin/builtin.go`, with local simulator tests in `test/sim`.
- New classification rules belong in `pkg/diagnose/engine.go` with localized EN/ZH/RU copy in `pkg/diagnose/i18n.go` and fixture tests in `pkg/diagnose/engine_test.go`.
