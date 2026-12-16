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
