package udp_test

import (
	"context"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/udp"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestUDPProber_HealthyEcho(t *testing.T) {
	ip, port := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{})

	p := udp.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "udp",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
		UDP: &model.UDPRequestOptions{
			Count:    6,
			Interval: 10 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected healthy UDP probe, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.UDP.Sent != 6 || res.UDP.Received != 6 || res.UDP.LossPercent != 0 {
		t.Fatalf("unexpected UDP stats: %+v", res.UDP)
	}
}

func TestUDPProber_LossJitterAndOutOfOrder(t *testing.T) {
	ip, port := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{
		DropEveryN:  3,
		JitterDelay: 25 * time.Millisecond,
		ReorderPair: true,
	})

	p := udp.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "udp",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   3 * time.Second,
		UDP: &model.UDPRequestOptions{
			Count:                9,
			Interval:             15 * time.Millisecond,
			LossThresholdPercent: 10.0,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrUDPHighLoss {
		t.Fatalf("expected %s, got success=%v code=%s", model.ErrUDPHighLoss, res.Success, res.ErrorCode)
	}
	if res.UDP.LossPercent < 25.0 {
		t.Fatalf("expected >=25%% loss, got %.2f%%", res.UDP.LossPercent)
	}
	if res.UDP.OutOfOrderCount < 1 {
		t.Fatalf("expected out-of-order count >= 1, got %d", res.UDP.OutOfOrderCount)
	}
	if res.UDP.JitterMS <= 0 {
		t.Fatalf("expected positive jitter, got %.2fms", res.UDP.JitterMS)
	}
}

func TestUDPProber_CustomGameHandshake(t *testing.T) {
	ip, port := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{
		CustomResponse: []byte{0xCA, 0xFE, 0x01, 0x02},
	})

	p := udp.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "udp",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
		UDP: &model.UDPRequestOptions{
			Count:           3,
			Interval:        10 * time.Millisecond,
			PayloadHex:      "deadbeef0001",
			ExpectPrefixHex: "cafe",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success || res.UDP.Mode != "custom" || res.UDP.Received != 3 {
		t.Fatalf("expected custom handshake success, got %+v (err=%s)", res.UDP, res.ErrorMessage)
	}
}

func TestUDPProber_BlockedTimeout(t *testing.T) {
	ip, port := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{DropEveryN: 1})

	p := udp.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "udp",
		Target:    ip,
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   500 * time.Millisecond,
		UDP: &model.UDPRequestOptions{
			Count:    3,
			Interval: 10 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrUDPTimeout {
		t.Fatalf("expected %s, got success=%v code=%s", model.ErrUDPTimeout, res.Success, res.ErrorCode)
	}
}
