//go:build darwin && !ios

package diagnose

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func detectDefaultGateway() (gateway string, iface string) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output()
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			gateway = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		} else if strings.HasPrefix(line, "interface:") {
			iface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return gateway, iface
}

func detectPlatformDNSServers() []string {
	return discoverSystemResolvers("/etc/resolv.conf")
}

func detectPlatformSystemProxy() *model.SystemProxyInfo {
	sp := &model.SystemProxyInfo{Source: "macos-scutil"}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "scutil", "--proxy").Output()
	if err != nil {
		return sp
	}
	kv := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 2)
		if len(parts) == 2 {
			kv[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" {
		sp.Enabled = true
		sp.HTTPProxy = "http://" + kv["HTTPProxy"]
		if kv["HTTPPort"] != "" {
			sp.HTTPProxy += ":" + kv["HTTPPort"]
		}
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" {
		sp.Enabled = true
		sp.HTTPSProxy = "http://" + kv["HTTPSProxy"]
		if kv["HTTPSPort"] != "" {
			sp.HTTPSProxy += ":" + kv["HTTPSPort"]
		}
	}
	if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" {
		sp.Enabled = true
		sp.SOCKSProxy = "socks5://" + kv["SOCKSProxy"]
		if kv["SOCKSPort"] != "" {
			sp.SOCKSProxy += ":" + kv["SOCKSPort"]
		}
	}
	if kv["ProxyAutoConfigEnable"] == "1" && kv["ProxyAutoConfigURLString"] != "" {
		sp.Enabled = true
		sp.PACURL = kv["ProxyAutoConfigURLString"]
	}
	return sp
}
