# VantaProbe Mobile SDK (Android & iOS) Integration Guide

VantaProbe's core (`pkg/mobile`, `pkg/diagnose`, `pkg/probe`) is 100% pure Go with zero CGO dependencies, making it directly bindable via `gomobile` into:
- **Android**: `vantaprobe.aar` (Kotlin / Java / Unity / Unreal)
- **iOS**: `VantaProbe.xcframework` (Swift / ObjC / Unity / Unreal)

## Why Hybrid WebView + Native SDK?

1. **Full 11-Module Diagnostics on Android & iOS**: Mobile browsers cannot access local NICs, default routes, system proxies, VPN tunnels, raw TCP/TLS certificates, or MTR hops. Embedding `pkg/mobile` + ~40 lines of store-compliant platform APIs unlocks all 11 diagnostic modules.
2. **Store-Compliant Privacy**: Zero sensitive permissions required — never reads MAC addresses, Wi-Fi SSID/BSSID, or IMEI (no Location permission prompts on iOS/Android).
3. **Zero-Release UI Updates**: Open `https://your-vantaprobe-server/diag` inside an in-app WebView and inject `VantaProbeNative`. The `/diag` page automatically detects the native bridge and upgrades from Web-only checks to the full 11-module native suite!

## Building the Mobile Libraries

```bash
# Install gomobile once:
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init

# Build Android AAR:
make build-android-aar

# Build iOS XCFramework (on macOS with Xcode):
make build-ios-xcframework
```

## Integration Examples

- **Android (Kotlin + `ConnectivityManager` + `WebView` Bridge)**: [android/VantaProbeBridge.kt](./android/VantaProbeBridge.kt)
- **iOS (Swift + `NWPathMonitor` + `CFNetworkCopySystemProxySettings` + `WKWebView` Bridge)**: [ios/VantaProbeBridge.swift](./ios/VantaProbeBridge.swift)
