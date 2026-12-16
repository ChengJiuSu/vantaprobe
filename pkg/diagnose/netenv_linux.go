//go:build linux && !android

package diagnose

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func detectDefaultGateway() (gateway string, iface string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		// Destination == 00000000 marks the default route.
		if fields[1] != "00000000" {
			continue
		}
		gwHex, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gwHex == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gwHex))
		return net.IP(b[:]).String(), fields[0]
	}
	return "", ""
}

func detectPlatformDNSServers() []string {
	return discoverSystemResolvers("/etc/resolv.conf")
}

func detectPlatformSystemProxy() *model.SystemProxyInfo {
	return &model.SystemProxyInfo{Source: "env"}
}
