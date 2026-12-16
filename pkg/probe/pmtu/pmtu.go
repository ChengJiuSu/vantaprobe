package pmtu

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

const (
	defaultMinMTU     = 1280
	defaultMaxMTU     = 1500
	reducedMTUThresh  = 1450
	ipv4UDPOverhead   = 28 // 20B IPv4 + 8B UDP
	ipv6UDPOverhead   = 48 // 40B IPv6 + 8B UDP
	binarySearchGrain = 8
)

// Prober performs binary-search Path MTU discovery using Don't Fragment (DF) UDP probes
// to detect EU DS-Lite / PPPoE / tunnel MTU blackholes.
type Prober struct{}

// New creates a new Path MTU prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "pmtu"
}

// Probe binary-searches effective path MTU between MinMTU (default 1280) and MaxMTU (default 1500).
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	defaultPort := req.Port
	if defaultPort <= 0 {
		defaultPort = 33434
	}
	host, port, err := probe.NormalizeHostPort(req.Target, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("pmtu probe target: %w", err)
	}

	opts := req.PMTU
	if opts == nil {
		opts = &model.PMTURequestOptions{}
	}
	minMTU := opts.MinMTU
	if minMTU <= 0 {
		minMTU = defaultMinMTU
	}
	maxMTU := opts.MaxMTU
	if maxMTU <= 0 {
		maxMTU = defaultMaxMTU
	}
	if minMTU > maxMTU {
		return nil, fmt.Errorf("invalid pmtu range: min_mtu (%d) > max_mtu (%d)", minMTU, maxMTU)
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

	isIPv6 := ipVer == model.IPVersion6
	overhead := ipv4UDPOverhead
	network := "udp4"
	if isIPv6 {
		overhead = ipv6UDPOverhead
		network = "udp6"
	}

	remoteAddr := net.JoinHostPort(ipStr, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout, FallbackDelay: -1}
	rawConn, err := dialer.DialContext(probeCtx, network, remoteAddr)
	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = false
		res.ErrorCode = model.ErrUDPTimeout
		res.ErrorMessage = err.Error()
		return res, nil
	}
	defer rawConn.Close()

	udpConn, ok := rawConn.(*net.UDPConn)
	if !ok {
		return nil, fmt.Errorf("expected *net.UDPConn")
	}

	degraded := false
	if sc, scErr := udpConn.SyscallConn(); scErr == nil {
		if dfErr := setDontFragment(sc, isIPv6); dfErr != nil {
			degraded = true
		}
	} else {
		degraded = true
	}

	// End-to-end echo verification is ON by default so upstream silent MTU blackholes are never
	// falsely reported as healthy 1500B. LocalKernelOnly explicitly opts into kernel-only EMSGSIZE checks.
	expectReply := !opts.LocalKernelOnly
	method := "udp-echo"
	if !expectReply {
		method = "udp-df-local-only"
		degraded = true
	}

	details := &model.PMTUDetails{
		RemoteAddr:         udpConn.RemoteAddr().String(),
		MinMTU:             minMTU,
		MaxMTU:             maxMTU,
		HeaderOverhead:     overhead,
		Method:             method,
		CapabilityDegraded: degraded,
	}
	res.PMTU = details

	perStepTimeout := timeout / 8
	if perStepTimeout < 120*time.Millisecond {
		perStepTimeout = 120 * time.Millisecond
	}
	if perStepTimeout > 400*time.Millisecond {
		perStepTimeout = 400 * time.Millisecond
	}

	// Binary search highest passing MTU in [minMTU, maxMTU].
	// 1. Fast path: test maxMTU first (1500B).
	// 2. If maxMTU fails, explicitly test minMTU (1280B) BEFORE binary search so:
	//    (a) endpoints without UDP echo capability are accurately marked PMTU_UNVERIFIABLE instead of
	//        triggering false CRITICAL network failures on healthy HTTP services, and
	//    (b) paths with an exact MTU equal to minMTU (e.g., 1280B) are always verified and never skipped.
	discovered := 0

	passedMax, reasonMax := tryMTUSize(probeCtx, udpConn, maxMTU, overhead, expectReply, perStepTimeout)
	details.Steps = append(details.Steps, model.PMTUStep{MTU: maxMTU, Passed: passedMax, Reason: reasonMax})
	if passedMax {
		discovered = maxMTU
	} else {
		passedMin, reasonMin := tryMTUSize(probeCtx, udpConn, minMTU, overhead, expectReply, perStepTimeout)
		details.Steps = append(details.Steps, model.PMTUStep{MTU: minMTU, Passed: passedMin, Reason: reasonMin})
		if !passedMin {
			details.DiscoveredMTU = 0
			res.DurationMS = probe.DurationMS(time.Since(start))
			res.Success = false
			if reasonMin == "EMSGSIZE" {
				res.ErrorCode = model.ErrPMTUReduced
				res.ErrorMessage = fmt.Sprintf("PMTU probe failed with EMSGSIZE even at minimum MTU %d", minMTU)
				return res, nil
			}
			// Timeout, ICMP port-unreachable (ECONNREFUSED), or other non-EMSGSIZE read failure at minMTU
			// means the remote endpoint does not support UDP echo verification — NOT a confirmed MTU blackhole.
			details.Unverifiable = true
			details.CapabilityDegraded = true
			res.ErrorCode = model.ErrPMTUUnverifiable
			res.ErrorMessage = fmt.Sprintf("path MTU cannot be verified at minimum MTU %d (%s)", minMTU, reasonMin)
			return res, nil
		}

		// minMTU succeeded: endpoint responds and path supports at least minMTU.
		discovered = minMTU
		low, high := minMTU+1, maxMTU-1
		for low <= high {
			if probeCtx.Err() != nil {
				break
			}
			mid := (low + high) / 2
			passed, reason := tryMTUSize(probeCtx, udpConn, mid, overhead, expectReply, perStepTimeout)
			details.Steps = append(details.Steps, model.PMTUStep{MTU: mid, Passed: passed, Reason: reason})
			if passed {
				discovered = mid
				if high-low <= binarySearchGrain {
					break
				}
				low = mid + 1
			} else {
				if high-low <= binarySearchGrain {
					break
				}
				high = mid - 1
			}
		}
	}

	details.DiscoveredMTU = discovered
	res.DurationMS = probe.DurationMS(time.Since(start))

	if discovered < reducedMTUThresh {
		res.Success = false
		res.ErrorCode = model.ErrPMTUReduced
		res.ErrorMessage = fmt.Sprintf("reduced path MTU detected: %d bytes (< %d)", discovered, reducedMTUThresh)
		return res, nil
	}

	res.Success = true
	return res, nil
}

func tryMTUSize(ctx context.Context, conn *net.UDPConn, mtu, overhead int, expectReply bool, stepTimeout time.Duration) (bool, string) {
	payloadSize := mtu - overhead
	if payloadSize <= 0 {
		return false, "invalid payload size"
	}
	payload := bytes.Repeat([]byte{'M'}, payloadSize)

	if _, err := conn.Write(payload); err != nil {
		if isMsgSizeErr(err) {
			return false, "EMSGSIZE"
		}
		if isPortRefusedErr(err) {
			return false, "port-unreachable"
		}
		return false, err.Error()
	}

	if !expectReply {
		return true, "ok"
	}

	deadline := time.Now().Add(stepTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, max(payloadSize+64, 2048))
	n, err := conn.Read(buf)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return false, "blackhole-timeout"
		}
		if isMsgSizeErr(err) {
			return false, "EMSGSIZE"
		}
		if isPortRefusedErr(err) {
			return false, "port-unreachable"
		}
		return false, err.Error()
	}
	if n >= payloadSize {
		return true, "echo-ok"
	}
	return false, fmt.Sprintf("short-echo(%d<%d)", n, payloadSize)
}

func isPortRefusedErr(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "actively refused") ||
		strings.Contains(msg, "forcibly closed")
}
