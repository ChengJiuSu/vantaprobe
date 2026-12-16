package tcp_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/tcp"
)

func TestTCPProber_IPv4Success(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	p := tcp.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "tcp",
		Target:    "127.0.0.1",
		Port:      addr.Port,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected success, got code=%s msg=%s", res.ErrorCode, res.ErrorMessage)
	}
	if res.IPVersion != model.IPVersion4 || res.ResolvedIP != "127.0.0.1" {
		t.Fatalf("unexpected IP metadata: ip=%s ver=%s", res.ResolvedIP, res.IPVersion)
	}
	if res.TCP == nil || res.TCP.ConnectMS < 0 {
		t.Fatalf("expected valid TCP details, got %+v", res.TCP)
	}
}

func TestTCPProber_ConnRefused(t *testing.T) {
	// Grab an ephemeral port and immediately close it so the OS refuses connections.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	p := tcp.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "tcp",
		Target:    "127.0.0.1",
		Port:      closedPort,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("expected failure on closed port")
	}
	if res.ErrorCode != model.ErrTCPConnRefused {
		t.Fatalf("expected %s, got %s (%s)", model.ErrTCPConnRefused, res.ErrorCode, res.ErrorMessage)
	}
}
