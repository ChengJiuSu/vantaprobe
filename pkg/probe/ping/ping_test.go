package ping

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
)

func TestPingTCPBurstSuccess(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	p := New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "ping",
		Target:    "127.0.0.1",
		Port:      addr.Port,
		Timeout:   3 * time.Second,
		IPVersion: model.IPVersion4,
		Ping: &model.PingRequestOptions{
			Count:      5,
			Interval:   15 * time.Millisecond,
			PreferMode: "tcp",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success || res.Ping == nil {
		t.Fatalf("expected successful ping burst, got %+v", res)
	}
	if res.Ping.Sent != 5 || res.Ping.Received != 5 || res.Ping.LossPercent != 0 {
		t.Fatalf("unexpected ping stats: %+v", res.Ping)
	}
	if res.Ping.Mode != "tcp-burst" {
		t.Fatalf("expected tcp-burst mode, got %s", res.Ping.Mode)
	}
}

func TestPingTCPBurstAllLossOnClosedPort(t *testing.T) {
	// Bind and immediately close a local port so TCP dial fails deterministically.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	p := New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "ping",
		Target:    "127.0.0.1",
		Port:      port,
		Timeout:   2 * time.Second,
		IPVersion: model.IPVersion4,
		Ping: &model.PingRequestOptions{
			Count:      3,
			Interval:   10 * time.Millisecond,
			PreferMode: "tcp",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrPingTimeout || res.Ping == nil || res.Ping.LossPercent != 100 {
		t.Fatalf("expected 100%% loss PING_TIMEOUT, got %+v", res)
	}
}
