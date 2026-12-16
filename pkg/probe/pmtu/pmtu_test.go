package pmtu_test

import (
	"context"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/pmtu"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestPMTUProber_DetectsBlackholeAt1380(t *testing.T) {
	ip, port := sim.StartPMTUBlackholeEcho(t, 1380)

	p := pmtu.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "pmtu",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   3 * time.Second,
		PMTU: &model.PMTURequestOptions{
			MinMTU:      1280,
			MaxMTU:      1500,
			ExpectReply: true,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrPMTUReduced {
		t.Fatalf("expected %s, got success=%v code=%s (%s)", model.ErrPMTUReduced, res.Success, res.ErrorCode, res.ErrorMessage)
	}
	if res.PMTU.DiscoveredMTU < 1365 || res.PMTU.DiscoveredMTU > 1385 {
		t.Fatalf("expected discovered MTU near 1380, got %d (steps=%+v)", res.PMTU.DiscoveredMTU, res.PMTU.Steps)
	}
}

func TestPMTUProber_Healthy1500(t *testing.T) {
	ip, port := sim.StartPMTUBlackholeEcho(t, 1500)

	p := pmtu.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "pmtu",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
		PMTU: &model.PMTURequestOptions{
			MinMTU:      1280,
			MaxMTU:      1500,
			ExpectReply: true,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected healthy 1500 MTU, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.PMTU.DiscoveredMTU != 1500 {
		t.Fatalf("expected discovered MTU 1500, got %d", res.PMTU.DiscoveredMTU)
	}
}

func TestPMTUProber_DefaultModeDetectsBlackholeAt1380(t *testing.T) {
	ip, port := sim.StartPMTUBlackholeEcho(t, 1380)

	// Default options (PMTU: nil) MUST detect upstream 1380B silent blackhole instead of falsely reporting 1500B healthy.
	p := pmtu.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "pmtu",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrPMTUReduced {
		t.Fatalf("expected default mode to detect blackhole (%s), got success=%v code=%s mtu=%d",
			model.ErrPMTUReduced, res.Success, res.ErrorCode, res.PMTU.DiscoveredMTU)
	}
	if res.PMTU.DiscoveredMTU < 1365 || res.PMTU.DiscoveredMTU > 1385 {
		t.Fatalf("expected discovered MTU near 1380, got %d", res.PMTU.DiscoveredMTU)
	}
}

func TestPMTUProber_ExactMinimumBoundary1280(t *testing.T) {
	ip, port := sim.StartPMTUBlackholeEcho(t, 1280)

	p := pmtu.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "pmtu",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   3 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrPMTUReduced {
		t.Fatalf("expected %s at exact 1280 boundary, got success=%v code=%s (%s)",
			model.ErrPMTUReduced, res.Success, res.ErrorCode, res.ErrorMessage)
	}
	if res.PMTU.DiscoveredMTU != 1280 {
		t.Fatalf("expected exact discovered MTU 1280, got %d (steps=%+v)", res.PMTU.DiscoveredMTU, res.PMTU.Steps)
	}
}

func TestPMTUProber_NoUDPEchoMarksUnverifiableNotCriticalFailure(t *testing.T) {
	// Simulate an ordinary HTTP server with no UDP echo service (drops 100% UDP packets).
	ip, port := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{DropEveryN: 1})

	p := pmtu.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "pmtu",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   1500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ErrorCode != model.ErrPMTUUnverifiable || !res.PMTU.Unverifiable || !res.PMTU.CapabilityDegraded {
		t.Fatalf("expected PMTU_UNVERIFIABLE with Unverifiable=true, got code=%s details=%+v", res.ErrorCode, res.PMTU)
	}
}
