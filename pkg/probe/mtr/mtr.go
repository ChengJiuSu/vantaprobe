package mtr

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// HopProbeFunc allows deterministic testing of MTR hop aggregation and GeoIP/ASN enrichment
// without requiring CAP_NET_RAW or public internet access.
type HopProbeFunc func(ctx context.Context, dst net.IP, ttl, seq int, perHopTimeout time.Duration) (hopIP string, rtt time.Duration, reached bool, err error)

// Prober performs Paris-style hop-by-hop route tracing with offline GeoIP/ASN enrichment
// and graceful unprivileged fallback when raw/ICMP sockets are unavailable.
type Prober struct {
	Geo       probe.GeoLookup
	HopRunner HopProbeFunc
}

// New creates a new MTR prober with an optional offline GeoLookup implementation.
func New(geo probe.GeoLookup) *Prober {
	if geo == nil {
		geo = probe.NoopGeoLookup{}
	}
	return &Prober{Geo: geo}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "mtr"
}

// Probe traces hops toward target and annotates each hop with loss, RTT stats, and ASN/Geo metadata.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	defaultPort := req.Port
	if defaultPort <= 0 {
		defaultPort = 443
	}
	host, port, err := probe.NormalizeHostPort(req.Target, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("mtr probe target: %w", err)
	}

	opts := req.MTR
	if opts == nil {
		opts = &model.MTRRequestOptions{}
	}
	maxHops := opts.MaxHops
	if maxHops <= 0 {
		maxHops = 20
	}
	if maxHops > 64 {
		maxHops = 64
	}
	cycles := opts.Cycles
	if cycles <= 0 {
		cycles = 3
	}

	timeout := probe.EffectiveTimeout(req.Timeout)
	if req.Timeout == 0 {
		timeout = 12 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	res := &model.ProbeResult{
		Protocol:  p.Name(),
		Target:    host,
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
	dstIP := net.ParseIP(ipStr)

	details := &model.MTRDetails{
		RemoteIP: ipStr,
	}
	res.MTR = details

	// Injected test runner path.
	if p.HopRunner != nil {
		details.ProbeMode = "icmp"
		hops, reached := p.runHopLoop(probeCtx, dstIP, maxHops, cycles, 500*time.Millisecond, p.HopRunner)
		details.Hops = p.enrichHops(hops)
		details.ReachedTarget = reached
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = len(details.Hops) > 0
		return res, nil
	}

	// Attempt ICMP socket (unprivileged datagram ICMP first, then raw ICMP) unless tcp-fallback requested.
	if !strings.EqualFold(opts.PreferMode, "tcp-fallback") {
		conn, mode, openErr := openICMPSocket(ipVer)
		if openErr == nil {
			defer conn.Close()
			details.ProbeMode = mode
			icmpID := os.Getpid() & 0xffff
			runner := makeICMPHopsRunner(conn, ipVer, icmpID)
			perHop := 600 * time.Millisecond
			hops, reached := p.runHopLoop(probeCtx, dstIP, maxHops, cycles, perHop, runner)
			details.Hops = p.enrichHops(hops)
			details.ReachedTarget = reached
			res.DurationMS = probe.DurationMS(time.Since(start))
			res.Success = true
			return res, nil
		}
	}

	// Graceful unprivileged fallback: measure destination reachability & loss over TCP cycles.
	details.ProbeMode = "tcp-fallback"
	details.CapabilityDegraded = true
	hop, reached := runTCPFallback(probeCtx, ipStr, ipVer, port, cycles, min(timeout/time.Duration(cycles), 2*time.Second))
	details.Hops = p.enrichHops([]model.MTRHop{hop})
	details.ReachedTarget = reached
	res.DurationMS = probe.DurationMS(time.Since(start))
	res.Success = reached
	if !reached {
		res.ErrorCode = model.ErrTCPTimeout
		res.ErrorMessage = fmt.Sprintf("mtr tcp-fallback failed to reach %s:%d", ipStr, port)
	}
	return res, nil
}

type hopAccum struct {
	ttl      int
	ip       string
	sent     int
	received int
	rtts     []float64
	reached  bool
}

func (p *Prober) runHopLoop(ctx context.Context, dstIP net.IP, maxHops, cycles int, perHopTimeout time.Duration, fn HopProbeFunc) ([]model.MTRHop, bool) {
	accums := make(map[int]*hopAccum, maxHops)
	discoveredMaxTTL := maxHops
	reachedAny := false
	seq := 1

	for cycle := 0; cycle < cycles; cycle++ {
		if ctx.Err() != nil {
			break
		}
		for ttl := 1; ttl <= discoveredMaxTTL; ttl++ {
			if ctx.Err() != nil {
				break
			}
			acc, ok := accums[ttl]
			if !ok {
				acc = &hopAccum{ttl: ttl}
				accums[ttl] = acc
			}
			acc.sent++
			hopIP, rtt, reached, err := fn(ctx, dstIP, ttl, seq, perHopTimeout)
			seq++
			if err == nil && hopIP != "" {
				acc.received++
				if acc.ip == "" {
					acc.ip = hopIP
				}
				acc.rtts = append(acc.rtts, probe.DurationMS(rtt))
				if reached {
					acc.reached = true
					reachedAny = true
					if ttl < discoveredMaxTTL {
						discoveredMaxTTL = ttl
					}
					break
				}
			}
		}
	}

	hops := make([]model.MTRHop, 0, discoveredMaxTTL)
	for ttl := 1; ttl <= discoveredMaxTTL; ttl++ {
		acc, ok := accums[ttl]
		if !ok {
			continue
		}
		h := model.MTRHop{
			TTL:      acc.ttl,
			IP:       acc.ip,
			Sent:     acc.sent,
			Received: acc.received,
		}
		if acc.sent > 0 {
			h.LossPercent = round2(float64(acc.sent-acc.received) / float64(acc.sent) * 100.0)
		}
		if len(acc.rtts) > 0 {
			minV, maxV, sum := acc.rtts[0], acc.rtts[0], 0.0
			for _, v := range acc.rtts {
				if v < minV {
					minV = v
				}
				if v > maxV {
					maxV = v
				}
				sum += v
			}
			h.MinMS = round2(minV)
			h.MaxMS = round2(maxV)
			h.AvgMS = round2(sum / float64(len(acc.rtts)))
		}
		hops = append(hops, h)
	}
	return hops, reachedAny
}

func (p *Prober) enrichHops(hops []model.MTRHop) []model.MTRHop {
	geo := p.Geo
	if geo == nil {
		geo = probe.NoopGeoLookup{}
	}
	var prevASN uint
	for i := range hops {
		if hops[i].IP == "" {
			continue
		}
		ip := net.ParseIP(hops[i].IP)
		if info, ok := geo.LookupIP(ip); ok {
			hops[i].ASN = info.ASN
			hops[i].ISP = info.ISP
			hops[i].Country = info.Country
			hops[i].City = info.City
			if info.ASN != 0 {
				if prevASN != 0 && info.ASN != prevASN {
					hops[i].ASNChanged = true
				}
				prevASN = info.ASN
			}
		}
	}
	return hops
}

func openICMPSocket(ipVer model.IPVersion) (*icmp.PacketConn, string, error) {
	if ipVer == model.IPVersion6 {
		if c, err := icmp.ListenPacket("udp6", "::"); err == nil {
			return c, "icmp-unpriv", nil
		}
		if c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::"); err == nil {
			return c, "icmp", nil
		}
		return nil, "", fmt.Errorf("unable to open IPv6 ICMP socket")
	}

	if c, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		return c, "icmp-unpriv", nil
	}
	if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		return c, "icmp", nil
	}
	return nil, "", fmt.Errorf("unable to open IPv4 ICMP socket")
}

func makeICMPHopsRunner(conn *icmp.PacketConn, ipVer model.IPVersion, icmpID int) HopProbeFunc {
	return func(ctx context.Context, dst net.IP, ttl, seq int, perHopTimeout time.Duration) (string, time.Duration, bool, error) {
		var (
			msgType icmp.Type
			proto   int
			dstAddr net.Addr
		)
		if ipVer == model.IPVersion6 {
			msgType = ipv6.ICMPTypeEchoRequest
			proto = 58
			if pc6 := conn.IPv6PacketConn(); pc6 != nil {
				if err := pc6.SetHopLimit(ttl); err != nil {
					return "", 0, false, err
				}
			}
			dstAddr = &net.UDPAddr{IP: dst}
			if _, ok := conn.LocalAddr().(*net.IPAddr); ok {
				dstAddr = &net.IPAddr{IP: dst}
			}
		} else {
			msgType = ipv4.ICMPTypeEcho
			proto = 1
			if pc4 := conn.IPv4PacketConn(); pc4 != nil {
				if err := pc4.SetTTL(ttl); err != nil {
					return "", 0, false, err
				}
			}
			dstAddr = &net.UDPAddr{IP: dst}
			if _, ok := conn.LocalAddr().(*net.IPAddr); ok {
				dstAddr = &net.IPAddr{IP: dst}
			}
		}

		msg := icmp.Message{
			Type: msgType,
			Code: 0,
			Body: &icmp.Echo{
				ID:   icmpID,
				Seq:  seq,
				Data: []byte("vantaprobe-mtr"),
			},
		}
		wire, err := msg.Marshal(nil)
		if err != nil {
			return "", 0, false, err
		}

		sentAt := time.Now()
		if _, err := conn.WriteTo(wire, dstAddr); err != nil {
			return "", 0, false, err
		}

		deadline := time.Now().Add(perHopTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetReadDeadline(deadline)

		buf := make([]byte, 1500)
		for {
			n, peer, rErr := conn.ReadFrom(buf)
			if rErr != nil {
				return "", 0, false, rErr
			}
			rtt := time.Since(sentAt)
			parsed, pErr := icmp.ParseMessage(proto, buf[:n])
			if pErr != nil {
				continue
			}
			peerIP := extractAddrIP(peer)
			switch parsed.Type {
			case ipv4.ICMPTypeEchoReply, ipv6.ICMPTypeEchoReply:
				if echo, ok := parsed.Body.(*icmp.Echo); ok && echo.Seq == seq {
					return peerIP, rtt, true, nil
				}
			case ipv4.ICMPTypeTimeExceeded, ipv6.ICMPTypeTimeExceeded:
				return peerIP, rtt, peerIP == dst.String(), nil
			}
		}
	}
}

func runTCPFallback(ctx context.Context, ipStr string, ipVer model.IPVersion, port, cycles int, perCycleTimeout time.Duration) (model.MTRHop, bool) {
	network := "tcp4"
	if ipVer == model.IPVersion6 {
		network = "tcp6"
	}
	addr := net.JoinHostPort(ipStr, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: perCycleTimeout, FallbackDelay: -1}

	var rtts []float64
	sent := 0
	for i := 0; i < cycles; i++ {
		if ctx.Err() != nil {
			break
		}
		sent++
		t0 := time.Now()
		c, err := dialer.DialContext(ctx, network, addr)
		if err == nil {
			rtts = append(rtts, probe.DurationMS(time.Since(t0)))
			_ = c.Close()
		}
	}

	hop := model.MTRHop{
		TTL:      1,
		IP:       ipStr,
		Sent:     sent,
		Received: len(rtts),
	}
	if sent > 0 {
		hop.LossPercent = round2(float64(sent-len(rtts)) / float64(sent) * 100.0)
	}
	if len(rtts) > 0 {
		minV, maxV, sum := rtts[0], rtts[0], 0.0
		for _, v := range rtts {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
			sum += v
		}
		hop.MinMS = round2(minV)
		hop.MaxMS = round2(maxV)
		hop.AvgMS = round2(sum / float64(len(rtts)))
	}
	return hop, len(rtts) > 0
}

func extractAddrIP(addr net.Addr) string {
	switch a := addr.(type) {
	case *net.IPAddr:
		return a.IP.String()
	case *net.UDPAddr:
		return a.IP.String()
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err == nil {
			return host
		}
		return addr.String()
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
