package ping

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Prober measures continuous RTT quantiles (min/avg/p50/p95/max), packet loss, and RFC 3550 jitter.
// It tries unprivileged ICMP first when permitted, and degrades seamlessly to TCP SYN-ACK burst
// so it runs reliably without root on Android, iOS, macOS, Windows, and Linux containers.
type Prober struct{}

// New creates a new privilege-safe Ping prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "ping"
}

// Probe executes a ping burst against req.Target and populates ProbeResult.Ping.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	defaultPort := req.Port
	if defaultPort <= 0 {
		defaultPort = 443
	}
	host, port, err := probe.NormalizeHostPort(req.Target, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("ping probe target: %w", err)
	}

	opts := req.Ping
	if opts == nil {
		opts = &model.PingRequestOptions{}
	}
	count := opts.Count
	if count <= 0 {
		count = 6
	}
	if count > 30 {
		count = 30
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 80 * time.Millisecond
	}
	lossThreshold := opts.LossThresholdPercent
	if lossThreshold <= 0 {
		lossThreshold = 10.0
	}
	preferMode := strings.ToLower(strings.TrimSpace(opts.PreferMode))
	if preferMode == "" {
		preferMode = "auto"
	}

	timeout := probe.EffectiveTimeout(req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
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

	perTryTimeout := timeout / time.Duration(count)
	if perTryTimeout < 400*time.Millisecond {
		perTryTimeout = 400 * time.Millisecond
	}
	if perTryTimeout > 2*time.Second {
		perTryTimeout = 2 * time.Second
	}

	var details *model.PingDetails
	if preferMode != "tcp" {
		if d, ok := tryICMPBurst(probeCtx, ipStr, ipVer, count, interval, perTryTimeout); ok {
			details = d
		}
	}
	if details == nil {
		details = runTCPBurst(probeCtx, ipStr, port, ipVer, count, interval, perTryTimeout, preferMode == "icmp")
	}

	res.DurationMS = probe.DurationMS(time.Since(start))
	res.Ping = details

	switch {
	case details.Received == 0:
		res.Success = false
		res.ErrorCode = model.ErrPingTimeout
		res.ErrorMessage = fmt.Sprintf("100%% packet loss (%d/%d lost via %s)", details.Sent, details.Sent, details.Mode)
	case details.LossPercent > lossThreshold:
		res.Success = false
		res.ErrorCode = model.ErrPingHighLoss
		res.ErrorMessage = fmt.Sprintf("high ping loss %.1f%% (%d/%d received via %s)", details.LossPercent, details.Received, details.Sent, details.Mode)
	default:
		res.Success = true
		res.ErrorCode = model.ErrNone
	}
	return res, nil
}

func tryICMPBurst(ctx context.Context, ipStr string, ipVer model.IPVersion, count int, interval, perTry time.Duration) (*model.PingDetails, bool) {
	isV6 := ipVer == model.IPVersion6
	network := "udp4"
	rawNet := "ip4:icmp"
	bindAddr := "0.0.0.0"
	protoNum := 1
	var reqType icmp.Type = ipv4.ICMPTypeEcho
	var repType icmp.Type = ipv4.ICMPTypeEchoReply
	if isV6 {
		network = "udp6"
		rawNet = "ip6:ipv6-icmp"
		bindAddr = "::"
		protoNum = 58
		reqType = ipv6.ICMPTypeEchoRequest
		repType = ipv6.ICMPTypeEchoReply
	}

	mode := "icmp-dgram"
	conn, err := icmp.ListenPacket(network, bindAddr)
	if err != nil {
		mode = "icmp-raw"
		conn, err = icmp.ListenPacket(rawNet, bindAddr)
		if err != nil {
			return nil, false
		}
	}
	defer conn.Close()

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, false
	}
	var dst net.Addr
	if mode == "icmp-dgram" {
		dst = &net.UDPAddr{IP: ip}
	} else {
		dst = &net.IPAddr{IP: ip}
	}

	id := os.Getpid() & 0xffff
	buf := make([]byte, 1500)
	rtts := make([]float64, 0, count)
	sent := 0

	for seq := 1; seq <= count; seq++ {
		if ctx.Err() != nil {
			break
		}
		msg := icmp.Message{
			Type: reqType,
			Code: 0,
			Body: &icmp.Echo{
				ID:   id,
				Seq:  seq,
				Data: []byte("VANTAPROBE-PING"),
			},
		}
		wire, err := msg.Marshal(nil)
		if err != nil {
			break
		}
		sent++
		t0 := time.Now()
		if _, err := conn.WriteTo(wire, dst); err == nil {
			deadline := t0.Add(perTry)
			if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
				deadline = ctxDL
			}
			_ = conn.SetReadDeadline(deadline)
			for {
				n, _, rErr := conn.ReadFrom(buf)
				if rErr != nil {
					break
				}
				rm, pErr := icmp.ParseMessage(protoNum, buf[:n])
				if pErr != nil || rm.Type != repType {
					continue
				}
				echo, ok := rm.Body.(*icmp.Echo)
				if !ok || echo.Seq != seq {
					continue
				}
				if mode == "icmp-raw" && echo.ID != id {
					continue
				}
				rtts = append(rtts, probe.DurationMS(time.Since(t0)))
				break
			}
		}
		if seq < count {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}

	return buildPingDetails(ipStr, mode, false, sent, rtts), true
}

func runTCPBurst(ctx context.Context, ipStr string, port int, ipVer model.IPVersion, count int, interval, perTry time.Duration, degraded bool) *model.PingDetails {
	network := "tcp4"
	if ipVer == model.IPVersion6 {
		network = "tcp6"
	}
	remote := net.JoinHostPort(ipStr, strconv.Itoa(port))
	rtts := make([]float64, 0, count)
	sent := 0

	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		sent++
		dialCtx, cancel := context.WithTimeout(ctx, perTry)
		t0 := time.Now()
		d := &net.Dialer{Timeout: perTry}
		c, err := d.DialContext(dialCtx, network, remote)
		elapsed := probe.DurationMS(time.Since(t0))
		cancel()
		if err == nil {
			_ = c.Close()
			rtts = append(rtts, elapsed)
		}
		if i+1 < count {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}

	return buildPingDetails(remote, "tcp-burst", degraded, sent, rtts)
}

func buildPingDetails(remote, mode string, degraded bool, sent int, rtts []float64) *model.PingDetails {
	d := &model.PingDetails{
		RemoteAddr:         remote,
		Mode:               mode,
		CapabilityDegraded: degraded,
		Sent:               sent,
		Received:           len(rtts),
	}
	if sent > 0 {
		d.LossPercent = round2((float64(sent-len(rtts)) / float64(sent)) * 100.0)
	}
	if len(rtts) == 0 {
		return d
	}

	var sum, jitter float64
	for i, r := range rtts {
		sum += r
		if i > 0 {
			diff := math.Abs(r - rtts[i-1])
			jitter += (diff - jitter) / 16.0
		}
	}
	sorted := append([]float64(nil), rtts...)
	sort.Float64s(sorted)

	d.MinMS = round2(sorted[0])
	d.MaxMS = round2(sorted[len(sorted)-1])
	d.AvgMS = round2(sum / float64(len(sorted)))
	d.P50MS = round2(percentile(sorted, 0.50))
	d.P95MS = round2(percentile(sorted, 0.95))
	d.JitterMS = round2(jitter)
	return d
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
