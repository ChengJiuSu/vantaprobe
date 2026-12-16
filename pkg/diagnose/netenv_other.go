//go:build (!linux && !darwin && !windows) || android || ios

package diagnose

import "github.com/ChengJiuSu/vantaprobe/pkg/model"

func detectDefaultGateway() (gateway string, iface string) {
	return "", ""
}

func detectPlatformDNSServers() []string {
	return nil
}

func detectPlatformSystemProxy() *model.SystemProxyInfo {
	return &model.SystemProxyInfo{Source: "sandbox"}
}
