package com.example.vantaprobe

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.webkit.JavascriptInterface
import android.webkit.WebView
import org.json.JSONArray
import org.json.JSONObject
import mobile.Mobile
import mobile.ProgressListener
import java.net.Inet4Address
import java.net.Inet6Address
import java.util.concurrent.Executors

/**
 * Store-compliant Android bridge for VantaProbe Mobile SDK (vantaprobe.aar).
 * Requires ONLY android.permission.INTERNET and android.permission.ACCESS_NETWORK_STATE.
 * Never accesses MAC address, Wi-Fi SSID, or Location permissions.
 *
 * Usage in Activity/Fragment:
 *   webView.settings.javaScriptEnabled = true
 *   webView.addJavascriptInterface(VantaProbeBridge(context, webView), "VantaProbeNative")
 *   webView.loadUrl("https://your-vantaprobe-server/diag")
 */
class VantaProbeBridge(
    private val context: Context,
    private val webView: WebView
) {
    private val executor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    @JavascriptInterface
    fun isAvailable(): Boolean = true

    @JavascriptInterface
    fun platform(): String = "android"

    /**
     * Triggered automatically by /diag when opened inside the Android WebView.
     * Results are delivered back to window.__vpNativeComplete(resultJson) and
     * progress updates to window.__vpNativeProgress(percent, stage).
     */
    @JavascriptInterface
    fun runDiagnosis(configJson: String) {
        executor.execute {
            try {
                val cfg = JSONObject(configJson)
                cfg.put("source", "android-sdk")
                cfg.put("full_audit", true)
                cfg.put("platform_env_json", collectAndroidNetEnvJson())

                val listener = ProgressListener { percent, stage ->
                    val safeStage = JSONObject.quote(stage ?: "")
                    mainHandler.post {
                        webView.evaluateJavascript(
                            "window.__vpNativeProgress && window.__vpNativeProgress($percent, $safeStage);",
                            null
                        )
                    }
                }

                val resultJson = Mobile.runAndUploadJSON(cfg.toString(), listener)
                val quoted = JSONObject.quote(resultJson)
                mainHandler.post {
                    webView.evaluateJavascript(
                        "window.__vpNativeComplete && window.__vpNativeComplete($quoted, null);",
                        null
                    )
                }
            } catch (e: Throwable) {
                val quotedErr = JSONObject.quote(e.message ?: e.toString())
                mainHandler.post {
                    webView.evaluateJavascript(
                        "window.__vpNativeComplete && window.__vpNativeComplete(null, $quotedErr);",
                        null
                    )
                }
            }
        }
    }

    /**
     * Collects Android NICs, active network type, DNS servers, default gateway,
     * system HTTP/PAC proxy, and VPN state via standard ConnectivityManager APIs.
     */
    fun collectAndroidNetEnvJson(): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNet = cm.activeNetwork
        val caps = if (activeNet != null) cm.getNetworkCapabilities(activeNet) else null
        val linkProps = if (activeNet != null) cm.getLinkProperties(activeNet) else null

        val netType = when {
            caps == null -> "unknown"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "unknown"
        }
        val vpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

        val dnsArr = JSONArray()
        linkProps?.dnsServers?.forEach { addr ->
            addr.hostAddress?.let { dnsArr.put(it) }
        }

        val v4Arr = JSONArray()
        val v6Arr = JSONArray()
        linkProps?.linkAddresses?.forEach { la ->
            val addr = la.address
            if (!addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                when (addr) {
                    is Inet4Address -> v4Arr.put(addr.hostAddress)
                    is Inet6Address -> v6Arr.put(addr.hostAddress)
                }
            }
        }

        var defaultGateway = ""
        linkProps?.routes?.forEach { route ->
            if (route.isDefaultRoute && route.gateway != null) {
                defaultGateway = route.gateway?.hostAddress ?: ""
            }
        }

        val ifaces = JSONArray()
        val ifaceName = linkProps?.interfaceName ?: ""
        if (ifaceName.isNotEmpty()) {
            val ifaceObj = JSONObject().apply {
                put("name", ifaceName)
                put("type", netType)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    put("mtu", linkProps?.mtu ?: 0)
                }
                put("ipv4s", v4Arr)
                put("ipv6s", v6Arr)
                put("is_up", true)
                put("is_vpn", vpnActive)
            }
            ifaces.put(ifaceObj)
        }

        val proxyInfo = linkProps?.httpProxy
        val sysProxy = JSONObject().apply {
            put("source", "android-linkprops")
            put("vpn_active", vpnActive)
            if (vpnActive && ifaceName.isNotEmpty()) {
                put("vpn_interfaces", JSONArray().put(ifaceName))
            }
            if (proxyInfo != null) {
                val pac = proxyInfo.pacFileUrl?.toString().orEmpty()
                val host = proxyInfo.host.orEmpty()
                val port = proxyInfo.port
                if (pac.isNotEmpty()) {
                    put("enabled", true)
                    put("pac_url", pac)
                } else if (host.isNotEmpty() && port > 0) {
                    put("enabled", true)
                    put("http_proxy", "http://$host:$port")
                    put("https_proxy", "http://$host:$port")
                }
            }
        }

        return JSONObject().apply {
            put("platform", "android")
            put("device_model", "${Build.MANUFACTURER} ${Build.MODEL}")
            put("os_version", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            put("active_network_type", netType)
            put("default_gateway", defaultGateway)
            put("default_interface", ifaceName)
            put("dns_servers", dnsArr)
            put("interfaces", ifaces)
            put("system_proxy", sysProxy)
        }.toString()
    }
}
