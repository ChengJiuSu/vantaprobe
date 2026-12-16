package diagnose

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// CollectClientNetEnv builds a privacy-safe comprehensive host/mobile network environment audit.
// When platformInjected is supplied (Android/iOS native bridge), it takes precedence over OS-specific probes
// that are restricted inside mobile sandboxes.
func CollectClientNetEnv(profile *model.DiagProfile, clientCtx *model.ClientContext, platformInjected *model.ClientNetEnv) *model.ClientNetEnv {
	env := &model.ClientNetEnv{
		Platform: runtime.GOOS,
	}

	if platformInjected != nil {
		cp := *platformInjected
		env = &cp
		if env.Platform == "" {
			env.Platform = runtime.GOOS
		}
		sanitizeSystemProxy(env.SystemProxy)
	}

	// 1. Local network interfaces (skip MAC/SSID for privacy & mobile store compliance).
	if len(env.Interfaces) == 0 {
		env.Interfaces = collectLocalInterfaces()
	}

	// 2. Default gateway & active interface (desktop OS helpers; mobile injects via platformInjected).
	if env.DefaultGateway == "" && env.DefaultInterface == "" {
		env.DefaultGateway, env.DefaultInterface = detectDefaultGateway()
	}

	// 3. Active network type inference if not explicitly injected.
	if env.ActiveNetworkType == "" {
		env.ActiveNetworkType = inferActiveNetworkType(env.Interfaces, env.DefaultInterface)
	}

	// 4. Local DNS servers.
	if len(env.DNSServers) == 0 && clientCtx != nil && len(clientCtx.LocalResolvers) > 0 {
		env.DNSServers = append([]string(nil), clientCtx.LocalResolvers...)
	}
	if len(env.DNSServers) == 0 {
		env.DNSServers = detectPlatformDNSServers()
	}

	// 5. OS-level system proxy + env proxy + VPN interfaces.
	if env.SystemProxy == nil {
		env.SystemProxy = detectPlatformSystemProxy()
	}
	if env.SystemProxy == nil {
		env.SystemProxy = &model.SystemProxyInfo{}
	}
	envHints := detectProxyEnv()
	if len(envHints) > 0 {
		env.SystemProxy.EnvProxies = envHints
		env.SystemProxy.Enabled = true
		if env.SystemProxy.Source == "" {
			env.SystemProxy.Source = "env"
		}
	}
	for _, iface := range env.Interfaces {
		if iface.IsVPN && iface.IsUp {
			env.SystemProxy.VPNActive = true
			env.SystemProxy.VPNInterfaces = append(env.SystemProxy.VPNInterfaces, iface.Name)
		}
	}
	sanitizeSystemProxy(env.SystemProxy)

	// 6. Targeted hosts-file override check (strictly scoped to profile target hosts; skipped on mobile sandboxes).
	if len(env.HostsMatches) == 0 && env.Platform != "android" && env.Platform != "ios" && env.Platform != "web" {
		env.HostsMatches = checkHostsFileForTargets(defaultHostsFilePath(), profile)
	}

	// Sync enriched findings back onto ClientContext for uniform filtering and verdicts.
	if clientCtx != nil {
		if clientCtx.NetworkType == "" && env.ActiveNetworkType != "" {
			clientCtx.NetworkType = env.ActiveNetworkType
		}
		if len(clientCtx.LocalResolvers) == 0 && len(env.DNSServers) > 0 {
			clientCtx.LocalResolvers = append([]string(nil), env.DNSServers...)
			if clientCtx.LocalResolver == "" || clientCtx.LocalResolver == "system" {
				clientCtx.LocalResolver = env.DNSServers[0]
			}
		}
		if env.SystemProxy != nil {
			if env.SystemProxy.Enabled {
				clientCtx.ProxyDetected = true
				if env.SystemProxy.HTTPProxy != "" {
					clientCtx.ProxyHints = appendUnique(clientCtx.ProxyHints, "sys:http="+env.SystemProxy.HTTPProxy)
				}
				if env.SystemProxy.HTTPSProxy != "" {
					clientCtx.ProxyHints = appendUnique(clientCtx.ProxyHints, "sys:https="+env.SystemProxy.HTTPSProxy)
				}
				if env.SystemProxy.SOCKSProxy != "" {
					clientCtx.ProxyHints = appendUnique(clientCtx.ProxyHints, "sys:socks="+env.SystemProxy.SOCKSProxy)
				}
				if env.SystemProxy.PACURL != "" {
					clientCtx.ProxyHints = appendUnique(clientCtx.ProxyHints, "sys:pac="+env.SystemProxy.PACURL)
				}
			}
			if env.SystemProxy.VPNActive {
				clientCtx.VPNDetected = true
				for _, vi := range env.SystemProxy.VPNInterfaces {
					clientCtx.ProxyHints = appendUnique(clientCtx.ProxyHints, "vpn:"+vi)
				}
			}
		}
	}

	// 7. Build structured environment audit checklist.
	env.Checks = buildEnvChecks(env, clientCtx)
	return env
}

// ComputeHealthScore calculates a 0..100 overall network health score across targets and client environment.
func ComputeHealthScore(results []model.TargetDiagResult, clientVerdicts []model.Verdict) int {
	score := 100
	for _, r := range results {
		if !r.Healthy {
			deduct := 25
			for _, v := range r.Verdicts {
				if v.Severity == model.SeverityWarning && deduct > 12 {
					deduct = 12
				}
				if v.Severity == model.SeverityCritical {
					deduct = 25
					break
				}
			}
			score -= deduct
		} else {
			// Healthy target with high ping loss or latency warning still deducts slightly.
			for _, v := range r.Verdicts {
				if v.Severity == model.SeverityWarning {
					score -= 8
				}
			}
		}
	}
	for _, v := range clientVerdicts {
		switch v.Severity {
		case model.SeverityCritical:
			score -= 20
		case model.SeverityWarning:
			score -= 10
		}
	}
	if score < 0 {
		score = 0
	}
	return score
}

func collectLocalInterfaces() []model.NetworkInterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []model.NetworkInterfaceInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		isUp := iface.Flags&net.FlagUp != 0
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		var v4s, v6s []string
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			if ipNet.IP.To4() != nil {
				v4s = append(v4s, ipNet.IP.String())
			} else {
				v6s = append(v6s, ipNet.IP.String())
			}
		}
		if len(v4s) == 0 && len(v6s) == 0 {
			continue
		}
		iType, isVPN := classifyInterface(iface.Name)
		out = append(out, model.NetworkInterfaceInfo{
			Name:  iface.Name,
			Type:  iType,
			MTU:   iface.MTU,
			Flags: iface.Flags.String(),
			IPv4s: v4s,
			IPv6s: v6s,
			IsUp:  isUp,
			IsVPN: isVPN,
		})
	}
	return out
}

func classifyInterface(name string) (iType string, isVPN bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, pref := range vpnInterfacePrefixes {
		if strings.HasPrefix(lower, pref) {
			return "vpn", true
		}
	}
	switch {
	case strings.HasPrefix(lower, "wl"), strings.Contains(lower, "wi-fi"), strings.Contains(lower, "wifi"), strings.HasPrefix(lower, "ath"):
		return "wifi", false
	case strings.HasPrefix(lower, "rmnet"), strings.HasPrefix(lower, "ccmni"), strings.HasPrefix(lower, "pdp_ip"), strings.HasPrefix(lower, "wwan"):
		return "cellular", false
	case strings.HasPrefix(lower, "docker"), strings.HasPrefix(lower, "br-"), strings.HasPrefix(lower, "veth"), strings.HasPrefix(lower, "virbr"), strings.HasPrefix(lower, "vmnet"):
		return "virtual", false
	case strings.HasPrefix(lower, "eth"), strings.HasPrefix(lower, "en"), strings.Contains(lower, "ethernet"):
		return "ethernet", false
	default:
		return "unknown", false
	}
}

func inferActiveNetworkType(ifaces []model.NetworkInterfaceInfo, defIface string) string {
	for _, iface := range ifaces {
		if iface.IsVPN && iface.IsUp {
			return "vpn"
		}
	}
	if defIface != "" {
		for _, iface := range ifaces {
			if strings.EqualFold(iface.Name, defIface) && iface.Type != "" && iface.Type != "unknown" {
				return iface.Type
			}
		}
	}
	for _, iface := range ifaces {
		if iface.IsUp && iface.Type != "" && iface.Type != "virtual" && iface.Type != "unknown" {
			return iface.Type
		}
	}
	return "unknown"
}

func defaultHostsFilePath() string {
	if runtime.GOOS == "windows" {
		sysRoot := os.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		return sysRoot + `\System32\drivers\etc\hosts`
	}
	return "/etc/hosts"
}

func checkHostsFileForTargets(path string, profile *model.DiagProfile) []model.HostsEntryMatch {
	if profile == nil || len(profile.Targets) == 0 || path == "" {
		return nil
	}
	wantHosts := make(map[string]bool, len(profile.Targets))
	for _, t := range profile.Targets {
		h := strings.ToLower(strings.TrimSpace(t.Host))
		if h != "" && net.ParseIP(h) == nil {
			wantHosts[h] = true
		}
	}
	if len(wantHosts) == 0 {
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var matches []model.HostsEntryMatch
	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		if net.ParseIP(ip) == nil {
			continue
		}
		for _, host := range fields[1:] {
			lh := strings.ToLower(strings.TrimSpace(host))
			if wantHosts[lh] {
				key := lh + "|" + ip
				if !seen[key] {
					seen[key] = true
					matches = append(matches, model.HostsEntryMatch{Host: lh, MappedIP: ip})
				}
			}
		}
	}
	return matches
}

func sanitizeSystemProxy(sp *model.SystemProxyInfo) {
	if sp == nil {
		return
	}
	if sp.HTTPProxy != "" {
		sp.HTTPProxy = probe.SanitizeURL(sp.HTTPProxy)
	}
	if sp.HTTPSProxy != "" {
		sp.HTTPSProxy = probe.SanitizeURL(sp.HTTPSProxy)
	}
	if sp.SOCKSProxy != "" {
		sp.SOCKSProxy = probe.SanitizeURL(sp.SOCKSProxy)
	}
	if sp.PACURL != "" {
		sp.PACURL = probe.SanitizeURL(sp.PACURL)
	}
	for i := range sp.EnvProxies {
		sp.EnvProxies[i] = probe.SanitizeTextURLs(sp.EnvProxies[i])
	}
}

func buildEnvChecks(env *model.ClientNetEnv, c *model.ClientContext) []model.EnvCheckItem {
	checks := make([]model.EnvCheckItem, 0, 8)

	// 1. Active interfaces
	if len(env.Interfaces) > 0 {
		checks = append(checks, model.EnvCheckItem{
			Key:     "interfaces",
			Label:   "Local Network Interfaces",
			Status:  "ok",
			Details: fmt.Sprintf("%d active interface(s), network=%s", len(env.Interfaces), env.ActiveNetworkType),
		})
	} else {
		checks = append(checks, model.EnvCheckItem{
			Key:     "interfaces",
			Label:   "Local Network Interfaces",
			Status:  "warn",
			Details: "No non-loopback interfaces enumerated (sandboxed or offline)",
		})
	}

	// 2. Default gateway
	if env.DefaultGateway != "" {
		checks = append(checks, model.EnvCheckItem{
			Key:     "gateway",
			Label:   "Default Gateway",
			Status:  "ok",
			Details: fmt.Sprintf("%s (%s)", env.DefaultGateway, env.DefaultInterface),
		})
	} else {
		checks = append(checks, model.EnvCheckItem{
			Key:     "gateway",
			Label:   "Default Gateway",
			Status:  "na",
			Details: "Unavailable in current environment",
		})
	}

	// 3. Local DNS servers
	if len(env.DNSServers) > 0 {
		checks = append(checks, model.EnvCheckItem{
			Key:     "dns_servers",
			Label:   "System DNS Resolvers",
			Status:  "ok",
			Details: strings.Join(env.DNSServers, ", "),
		})
	} else {
		checks = append(checks, model.EnvCheckItem{
			Key:     "dns_servers",
			Label:   "System DNS Resolvers",
			Status:  "na",
			Details: "Using OS default resolver",
		})
	}

	// 4. Dual-stack IPv4/IPv6
	if c != nil {
		st := "ok"
		if !c.HasIPv4 && !c.HasIPv6 {
			st = "fail"
		}
		checks = append(checks, model.EnvCheckItem{
			Key:     "dual_stack",
			Label:   "IPv4 / IPv6 Stack",
			Status:  st,
			Details: fmt.Sprintf("IPv4=%v IPv6=%v (preferred=%s)", c.HasIPv4, c.HasIPv6, c.PreferredIPVersion),
		})
	}

	// 5. Proxy / VPN
	if env.SystemProxy != nil && (env.SystemProxy.Enabled || env.SystemProxy.VPNActive) {
		var parts []string
		if env.SystemProxy.Enabled {
			parts = append(parts, "System/Env Proxy Enabled")
		}
		if env.SystemProxy.VPNActive {
			parts = append(parts, "VPN Active ("+strings.Join(env.SystemProxy.VPNInterfaces, ",")+")")
		}
		checks = append(checks, model.EnvCheckItem{
			Key:     "proxy_vpn",
			Label:   "Proxy & VPN Environment",
			Status:  "warn",
			Details: strings.Join(parts, "; "),
		})
	} else {
		checks = append(checks, model.EnvCheckItem{
			Key:     "proxy_vpn",
			Label:   "Proxy & VPN Environment",
			Status:  "ok",
			Details: "Direct connection (no system proxy or VPN detected)",
		})
	}

	// 6. Hosts override check
	if env.Platform == "android" || env.Platform == "ios" || env.Platform == "web" {
		checks = append(checks, model.EnvCheckItem{
			Key:     "hosts_file",
			Label:   "Target Hosts Override Check",
			Status:  "na",
			Details: "Not applicable on sandboxed mobile/browser platform",
		})
	} else if len(env.HostsMatches) > 0 {
		var pairs []string
		for _, m := range env.HostsMatches {
			pairs = append(pairs, m.Host+"->"+m.MappedIP)
		}
		checks = append(checks, model.EnvCheckItem{
			Key:     "hosts_file",
			Label:   "Target Hosts Override Check",
			Status:  "warn",
			Details: "Static override detected: " + strings.Join(pairs, ", "),
		})
	} else {
		checks = append(checks, model.EnvCheckItem{
			Key:     "hosts_file",
			Label:   "Target Hosts Override Check",
			Status:  "ok",
			Details: "No static hosts-file overrides found for target domains",
		})
	}

	// 7. System clock skew
	if c != nil {
		absOff := c.ClockOffsetMS
		if absOff < 0 {
			absOff = -absOff
		}
		if absOff > 60000 {
			checks = append(checks, model.EnvCheckItem{
				Key:     "clock_skew",
				Label:   "System Clock Sync",
				Status:  "warn",
				Details: fmt.Sprintf("Clock differs by %dms (>60s TLS cert risk)", c.ClockOffsetMS),
			})
		} else {
			checks = append(checks, model.EnvCheckItem{
				Key:     "clock_skew",
				Label:   "System Clock Sync",
				Status:  "ok",
				Details: fmt.Sprintf("Offset %dms", c.ClockOffsetMS),
			})
		}
	}

	return checks
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}
