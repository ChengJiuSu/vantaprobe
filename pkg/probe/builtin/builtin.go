package builtin

import (
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/dns"
	httpprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/http"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/tcp"
	tlsprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/tls"
)

// NewRegistry returns a probe.Registry pre-populated with all built-in probers.
func NewRegistry() *probe.Registry {
	reg := probe.NewRegistry()
	reg.Register(dns.New())
	reg.Register(tcp.New())
	reg.Register(tlsprobe.New())
	reg.Register(httpprobe.New())
	return reg
}
