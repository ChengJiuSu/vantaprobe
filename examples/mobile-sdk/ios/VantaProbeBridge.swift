import Foundation
import Network
import WebKit
import CFNetwork
import Darwin
import VantaProbe // Built via `make build-ios-xcframework` from pkg/mobile

/// Store-compliant iOS WKWebView bridge for VantaProbe Mobile SDK (VantaProbe.xcframework).
/// Uses ONLY public Apple frameworks (Network, CFNetwork, Darwin getifaddrs).
/// Zero private APIs, zero MAC/SSID/Location access.
///
/// Usage:
///   let bridge = VantaProbeBridge(webView: webView)
///   webView.configuration.userContentController.add(bridge, name: "vantaprobe")
///   webView.load(URLRequest(url: URL(string: "https://your-vantaprobe-server/diag")!))
final class VantaProbeBridge: NSObject, WKScriptMessageHandler {
    private weak var webView: WKWebView?
    private let monitor = NWPathMonitor()
    private var currentPath: NWPath?

    init(webView: WKWebView) {
        self.webView = webView
        super.init()
        monitor.pathUpdateHandler = { [weak self] path in
            self?.currentPath = path
        }
        monitor.start(queue: DispatchQueue(label: "vantaprobe.nwmonitor"))
    }

    deinit {
        monitor.cancel()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "vantaprobe",
              let configJson = message.body as? String else { return }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            do {
                var cfg = (try? JSONSerialization.jsonObject(with: Data(configJson.utf8)) as? [String: Any]) ?? [:]
                cfg["source"] = "ios-sdk"
                cfg["full_audit"] = true
                cfg["platform_env_json"] = self.collectIOSNetEnvJson()
                let enrichedData = try JSONSerialization.data(withJSONObject: cfg)
                let enrichedJson = String(data: enrichedData, encoding: .utf8) ?? configJson

                let listener = BridgeProgressListener { [weak self] pct, stage in
                    let jsStage = Self.jsQuote(stage)
                    DispatchQueue.main.async {
                        self?.webView?.evaluateJavaScript(
                            "window.__vpNativeProgress && window.__vpNativeProgress(\(pct), \(jsStage));",
                            completionHandler: nil
                        )
                    }
                }

                var runErr: NSError?
                let resultJson = MobileRunAndUploadJSON(enrichedJson, listener, &runErr)
                DispatchQueue.main.async {
                    if let err = runErr {
                        let jsErr = Self.jsQuote(err.localizedDescription)
                        self.webView?.evaluateJavaScript(
                            "window.__vpNativeComplete && window.__vpNativeComplete(null, \(jsErr));",
                            completionHandler: nil
                        )
                    } else {
                        let jsRes = Self.jsQuote(resultJson)
                        self.webView?.evaluateJavaScript(
                            "window.__vpNativeComplete && window.__vpNativeComplete(\(jsRes), null);",
                            completionHandler: nil
                        )
                    }
                }
            } catch {
                let jsErr = Self.jsQuote(error.localizedDescription)
                DispatchQueue.main.async {
                    self.webView?.evaluateJavaScript(
                        "window.__vpNativeComplete && window.__vpNativeComplete(null, \(jsErr));",
                        completionHandler: nil
                    )
                }
            }
        }
    }

    /// Collects iOS active interfaces, Wi-Fi/Cellular/VPN type, and CFNetwork system proxy settings.
    func collectIOSNetEnvJson() -> String {
        let netType: String = {
            guard let p = currentPath else { return "unknown" }
            if p.usesInterfaceType(.wifi) { return "wifi" }
            if p.usesInterfaceType(.cellular) { return "cellular" }
            if p.usesInterfaceType(.wiredEthernet) { return "ethernet" }
            return "unknown"
        }()

        let (interfaces, vpnIfaces) = Self.enumerateInterfaces()
        let sysProxy = Self.readSystemProxy(vpnIfaces: vpnIfaces)

        let payload: [String: Any] = [
            "platform": "ios",
            "device_model": Self.hardwareModel(),
            "os_version": "iOS \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "active_network_type": vpnIfaces.isEmpty ? netType : "vpn",
            "interfaces": interfaces,
            "system_proxy": sysProxy,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let str = String(data: data, encoding: .utf8) else { return "{}" }
        return str
    }

    private static func readSystemProxy(vpnIfaces: [String]) -> [String: Any] {
        var sp: [String: Any] = [
            "source": "ios-cfnetwork",
            "enabled": false,
            "vpn_active": !vpnIfaces.isEmpty,
            "vpn_interfaces": vpnIfaces,
        ]
        guard let dict = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return sp
        }
        if let httpOn = dict[kCFNetworkProxiesHTTPEnable as String] as? Int, httpOn == 1,
           let host = dict[kCFNetworkProxiesHTTPProxy as String] as? String {
            let port = dict[kCFNetworkProxiesHTTPPort as String] as? Int ?? 80
            sp["enabled"] = true
            sp["http_proxy"] = "http://\(host):\(port)"
        }
        if let pacOn = dict[kCFNetworkProxiesProxyAutoConfigEnable as String] as? Int, pacOn == 1,
           let pacURL = dict[kCFNetworkProxiesProxyAutoConfigURLString as String] as? String {
            sp["enabled"] = true
            sp["pac_url"] = pacURL
        }
        return sp
    }

    private static func enumerateInterfaces() -> ([[String: Any]], [String]) {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return ([], []) }
        defer { freeifaddrs(ifaddrPtr) }

        var byName: [String: (v4: [String], v6: [String], isVPN: Bool, type: String)] = [:]
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let ptr = cur {
            let ifa = ptr.pointee
            let flags = Int32(ifa.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp && !isLoopback, let sa = ifa.ifa_addr {
                let family = sa.pointee.sa_family
                if family == UInt8(AF_INET) || family == UInt8(AF_INET6) {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: hostBuf).components(separatedBy: "%").first ?? ""
                        if !ip.hasPrefix("fe80:") && !ip.hasPrefix("169.254.") {
                            let name = String(cString: ifa.ifa_name)
                            let isVPN = name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp")
                            let iType = isVPN ? "vpn" : (name.hasPrefix("pdp_ip") ? "cellular" : (name.hasPrefix("en") ? "wifi" : "unknown"))
                            var entry = byName[name] ?? ([], [], isVPN, iType)
                            if family == UInt8(AF_INET) { entry.v4.append(ip) } else { entry.v6.append(ip) }
                            byName[name] = entry
                        }
                    }
                }
            }
            cur = ifa.ifa_next
        }

        var out: [[String: Any]] = []
        var vpnNames: [String] = []
        for (name, e) in byName.sorted(by: { $0.key < $1.key }) {
            if e.isVPN { vpnNames.append(name) }
            out.append([
                "name": name,
                "type": e.type,
                "ipv4s": e.v4,
                "ipv6s": e.v6,
                "is_up": true,
                "is_vpn": e.isVPN,
            ])
        }
        return (out, vpnNames)
    }

    private static func hardwareModel() -> String {
        var size = 0
        sysctlbyname("hw.machine", nil, &size, nil, 0)
        var machine = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("hw.machine", &machine, &size, nil, 0)
        return String(cString: machine)
    }

    private static func jsQuote(_ str: String) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: [str]),
              let arr = String(data: data, encoding: .utf8),
              arr.count >= 2 else { return "\"\"" }
        return String(arr.dropFirst().dropLast())
    }
}

private final class BridgeProgressListener: NSObject, MobileProgressListenerProtocol {
    private let cb: (Int, String) -> Void
    init(_ cb: @escaping (Int, String) -> Void) { self.cb = cb }
    func onProgress(_ percent: Int, stage: String?) {
        cb(percent, stage ?? "")
    }
}
