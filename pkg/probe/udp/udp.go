package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

var echoMagic = [4]byte{'V', 'P', '0', '1'}

// Prober performs L4 UDP burst loss, RTT quantiles, RFC 3550 jitter, out-of-order detection,
// and custom game-gateway hex handshake probing.
type Prober struct{}

// New creates a new UDP prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "udp"
}

// Probe sends a burst of sequenced UDP packets (or custom game handshake payloads) and measures
// loss, min/avg/max/p95 latency, RFC 3550 jitter, and packet reordering.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	defaultPort := req.Port
	if defaultPort <= 0 {
		defaultPort = 9000
	}
	host, port, err := probe.NormalizeHostPort(req.Target, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("udp probe target: %w", err)
	}

	opts := req.UDP
	if opts == nil {
		opts = &model.UDPRequestOptions{}
	}
	count := opts.Count
	if count <= 0 {
		count = 10
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	lossThreshold := opts.LossThresholdPercent
	if lossThreshold <= 0 {
		lossThreshold = 5.0
	}

	var customPayload []byte
	var expectPrefix []byte
	mode := "echo"
	if strings.TrimSpace(opts.PayloadHex) != "" {
		mode = "custom"
		customPayload, err = hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(opts.PayloadHex), " ", ""))
		if err != nil {
			return nil, fmt.Errorf("invalid udp payload_hex: %w", err)
		}
	}
	if strings.TrimSpace(opts.ExpectPrefixHex) != "" {
		expectPrefix, err = hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(opts.ExpectPrefixHex), " ", ""))
		if err != nil {
			return nil, fmt.Errorf("invalid udp expect_prefix_hex: %w", err)
		}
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

	network := "udp4"
	if ipVer == model.IPVersion6 {
		network = "udp6"
	}
	remoteAddr := net.JoinHostPort(ipStr, strconv.Itoa(port))

	dialer := &net.Dialer{Timeout: timeout, FallbackDelay: -1}
	conn, err := dialer.DialContext(probeCtx, network, remoteAddr)
	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = false
		res.ErrorCode = model.ErrUDPTimeout
		res.ErrorMessage = err.Error()
		return res, nil
	}
	defer conn.Close()

	details := &model.UDPDetails{
		RemoteAddr: conn.RemoteAddr().String(),
		Mode:       mode,
		Sent:       count,
	}
	res.UDP = details

	var (
		rtts       []float64
		outOfOrder int
	)

	if mode == "echo" {
		rtts, outOfOrder = runEchoBurst(probeCtx, conn, count, interval, timeout)
	} else {
		rtts = runCustomBurst(probeCtx, conn, customPayload, expectPrefix, count, interval, timeout)
	}

	details.Received = len(rtts)
	details.OutOfOrderCount = outOfOrder
	if details.Sent > 0 {
		details.LossPercent = round2(float64(details.Sent-details.Received) / float64(details.Sent) * 100.0)
	}

	if len(rtts) > 0 {
		details.JitterMS = round2(computeRFC3550Jitter(rtts))
		sorted := append([]float64(nil), rtts...)
		sort.Float64s(sorted)
		details.MinMS = round2(sorted[0])
		details.MaxMS = round2(sorted[len(sorted)-1])
		var sum float64
		for _, v := range sorted {
			sum += v
		}
		details.AvgMS = round2(sum / float64(len(sorted)))
		p95Idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
		if p95Idx < 0 {
			p95Idx = 0
		}
		if p95Idx >= len(sorted) {
			p95Idx = len(sorted) - 1
		}
		details.P95MS = round2(sorted[p95Idx])
	}

	res.DurationMS = probe.DurationMS(time.Since(start))

	if details.Received == 0 {
		res.Success = false
		res.ErrorCode = model.ErrUDPTimeout
		res.ErrorMessage = fmt.Sprintf("100%% UDP packet loss (%d/%d packets timed out)", details.Sent, details.Sent)
		return res, nil
	}
	if details.LossPercent > lossThreshold {
		res.Success = false
		res.ErrorCode = model.ErrUDPHighLoss
		res.ErrorMessage = fmt.Sprintf("UDP loss %.1f%% exceeded threshold %.1f%% (%d/%d received)", details.LossPercent, lossThreshold, details.Received, details.Sent)
		return res, nil
	}

	res.Success = true
	return res, nil
}

func runEchoBurst(ctx context.Context, conn net.Conn, count int, interval, timeout time.Duration) ([]float64, int) {
	var (
		mu         sync.Mutex
		sentAt     = make(map[uint32]time.Time, count)
		seen       = make(map[uint32]bool, count)
		rtts       = make([]float64, 0, count)
		maxSeqSeen uint32
		hasMax     bool
		outOfOrder int
	)

	stopRead := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-stopRead:
				return
			default:
			}
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
			if n < 16 || !bytes.Equal(buf[:4], echoMagic[:]) {
				continue
			}
			seq := binary.BigEndian.Uint32(buf[4:8])
			now := time.Now()

			mu.Lock()
			st, ok := sentAt[seq]
			if ok && !seen[seq] {
				seen[seq] = true
				rtts = append(rtts, probe.DurationMS(now.Sub(st)))
				if hasMax && seq < maxSeqSeen {
					outOfOrder++
				} else {
					maxSeqSeen = seq
					hasMax = true
				}
			}
			doneAll := len(seen) >= count
			mu.Unlock()
			if doneAll {
				return
			}
		}
	}()

	pkt := make([]byte, 16)
	copy(pkt[:4], echoMagic[:])
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		seq := uint32(i + 1)
		now := time.Now()
		binary.BigEndian.PutUint32(pkt[4:8], seq)
		binary.BigEndian.PutUint64(pkt[8:16], uint64(now.UnixNano()))

		mu.Lock()
		sentAt[seq] = now
		mu.Unlock()

		_, _ = conn.Write(pkt)
		if i < count-1 {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}

	// Wait for straggler replies up to a bounded drain window.
	drainWait := min(500*time.Millisecond, timeout/2)
	if drainWait < 150*time.Millisecond {
		drainWait = 150 * time.Millisecond
	}
	drainTimer := time.NewTimer(drainWait)
	defer drainTimer.Stop()

	checkTicker := time.NewTicker(15 * time.Millisecond)
	defer checkTicker.Stop()

drainLoop:
	for {
		mu.Lock()
		done := len(seen) >= count
		mu.Unlock()
		if done {
			break
		}
		select {
		case <-ctx.Done():
			break drainLoop
		case <-drainTimer.C:
			break drainLoop
		case <-checkTicker.C:
		}
	}

	close(stopRead)
	_ = conn.SetReadDeadline(time.Now())
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	return rtts, outOfOrder
}

func runCustomBurst(ctx context.Context, conn net.Conn, payload, expectPrefix []byte, count int, interval, timeout time.Duration) []float64 {
	perPktWait := timeout / time.Duration(max(count, 1))
	if perPktWait < 150*time.Millisecond {
		perPktWait = 150 * time.Millisecond
	}
	if perPktWait > 1*time.Second {
		perPktWait = 1 * time.Second
	}

	rtts := make([]float64, 0, count)
	buf := make([]byte, 2048)

	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		sentAt := time.Now()
		if _, err := conn.Write(payload); err == nil {
			deadline := time.Now().Add(perPktWait)
			if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
				deadline = ctxDeadline
			}
			_ = conn.SetReadDeadline(deadline)
			n, rErr := conn.Read(buf)
			if rErr == nil && n > 0 {
				if len(expectPrefix) == 0 || bytes.HasPrefix(buf[:n], expectPrefix) {
					rtts = append(rtts, probe.DurationMS(time.Since(sentAt)))
				}
			}
		}
		if i < count-1 {
			select {
			case <-ctx.Done():
			case <-time.After(interval):
			}
		}
	}
	return rtts
}

// computeRFC3550Jitter computes smoothed inter-packet delay variation from sequential RTT samples.
func computeRFC3550Jitter(rtts []float64) float64 {
	if len(rtts) < 2 {
		return 0
	}
	var jitter float64
	for i := 1; i < len(rtts); i++ {
		d := math.Abs(rtts[i] - rtts[i-1])
		jitter += (d - jitter) / 16.0
	}
	return jitter
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
