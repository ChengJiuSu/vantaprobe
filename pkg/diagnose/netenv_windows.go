//go:build windows

package diagnose

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func detectDefaultGateway() (gateway string, iface string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "route", "print", "0.0.0.0").Output()
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			if net.ParseIP(fields[2]) != nil {
				return fields[2], fields[3]
			}
		}
	}
	return "", ""
}

func detectPlatformDNSServers() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ipconfig", "/all").Output()
	if err != nil {
		return nil
	}
	var resolvers []string
	seen := make(map[string]bool)
	inDNS := false
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "DNS Servers") {
			inDNS = true
			if idx := strings.LastIndex(trimmed, ":"); idx >= 0 {
				ip := strings.TrimSpace(trimmed[idx+1:])
				if net.ParseIP(ip) != nil && !seen[ip] {
					seen[ip] = true
					resolvers = append(resolvers, ip)
				}
			}
			continue
		}
		if inDNS {
			if strings.Contains(trimmed, ":") && net.ParseIP(trimmed) == nil {
				inDNS = false
				continue
			}
			if net.ParseIP(trimmed) != nil && !seen[trimmed] {
				seen[trimmed] = true
				resolvers = append(resolvers, trimmed)
			}
		}
	}
	return resolvers
}

func detectPlatformSystemProxy() *model.SystemProxyInfo {
	sp := &model.SystemProxyInfo{Source: "windows-registry"}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`).Output()
	if err != nil {
		return sp
	}
	var proxyEnabled bool
	var proxyServer string
	var pacURL string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		switch fields[0] {
		case "ProxyEnable":
			proxyEnabled = fields[2] == "0x1"
		case "ProxyServer":
			proxyServer = fields[2]
		case "AutoConfigURL":
			pacURL = fields[2]
		}
	}
	if proxyEnabled && proxyServer != "" {
		sp.Enabled = true
		if strings.Contains(proxyServer, "=") {
			for _, part := range strings.Split(proxyServer, ";") {
				kv := strings.SplitN(part, "=", 2)
				if len(kv) != 2 {
					continue
				}
				switch strings.ToLower(kv[0]) {
				case "http":
					sp.HTTPProxy = "http://" + kv[1]
				case "https":
					sp.HTTPSProxy = "http://" + kv[1]
				case "socks":
					sp.SOCKSProxy = "socks5://" + kv[1]
				}
			}
		} else {
			sp.HTTPProxy = "http://" + proxyServer
			sp.HTTPSProxy = "http://" + proxyServer
		}
	}
	if pacURL != "" {
		sp.Enabled = true
		sp.PACURL = pacURL
	}
	return sp
}
