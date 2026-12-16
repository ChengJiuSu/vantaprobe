package builtin

import (
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/dns"
	httpprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/http"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/mtr"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/ping"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/pmtu"
	quicprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/quic"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/tcp"
	tlsprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/tls"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/udp"
)

// NewRegistry returns a probe.Registry pre-populated with all built-in probers (no-op GeoIP).
func NewRegistry() *probe.Registry {
	return NewRegistryWithGeo(nil)
}

// NewRegistryWithGeo returns a probe.Registry with all built-in probers wired to an optional GeoLookup.
func NewRegistryWithGeo(geo probe.GeoLookup) *probe.Registry {
	reg := probe.NewRegistry()
	reg.Register(dns.New())
	reg.Register(tcp.New())
	reg.Register(tlsprobe.New())
	reg.Register(httpprobe.New())
	reg.Register(udp.New())
	reg.Register(quicprobe.New())
	reg.Register(mtr.New(geo))
	reg.Register(pmtu.New())
	reg.Register(ping.New())
	return reg
}
