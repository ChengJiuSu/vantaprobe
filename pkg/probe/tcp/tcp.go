package tcp

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Prober performs strict single-family L4 TCP reachability and latency probes.
type Prober struct{}

// New creates a new TCP prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "tcp"
}

// Probe establishes a single TCP connection using an explicitly pinned IP family ("tcp4" or "tcp6")
// so Go's Happy Eyeballs never silently hides an IPv6 or IPv4 failure.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	defaultPort := req.Port
	if defaultPort <= 0 {
		defaultPort = 443
	}
	host, port, err := probe.NormalizeHostPort(req.Target, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("tcp probe target: %w", err)
	}

	probeCtx, cancel := probe.WithTimeout(ctx, req.Timeout)
	defer cancel()

	start := time.Now()
	res := &model.ProbeResult{
		Protocol:  p.Name(),
		Target:    net.JoinHostPort(host, strconv.Itoa(port)),
		IPVersion: req.IPVersion,
		Timestamp: start.UTC(),
	}

	ipStr, ipVer, err := probe.ResolveOneIP(probeCtx, host, req.ResolveIP, req.IPVersion)
	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = false
		res.ErrorCode = probe.ClassifyDNSError(err)
		res.ErrorMessage = err.Error()
		return res, nil
	}

	res.ResolvedIP = ipStr
	res.IPVersion = ipVer

	network := "tcp4"
	if ipVer == model.IPVersion6 {
		network = "tcp6"
	}

	remoteAddr := net.JoinHostPort(ipStr, strconv.Itoa(port))
	dialer := &net.Dialer{
		Timeout:       probe.EffectiveTimeout(req.Timeout),
		FallbackDelay: -1, // Disable Happy Eyeballs fallback.
	}

	dialStart := time.Now()
	conn, err := dialer.DialContext(probeCtx, network, remoteAddr)
	connectDur := time.Since(dialStart)
	res.DurationMS = probe.DurationMS(time.Since(start))

	details := &model.TCPDetails{
		RemoteAddr: remoteAddr,
		ConnectMS:  probe.DurationMS(connectDur),
	}
	res.TCP = details

	if err != nil {
		res.Success = false
		res.ErrorCode = probe.ClassifyTCPDialError(err)
		res.ErrorMessage = err.Error()
		return res, nil
	}
	defer conn.Close()

	details.LocalAddr = conn.LocalAddr().String()
	details.RemoteAddr = conn.RemoteAddr().String()
	res.Success = true
	return res, nil
}
