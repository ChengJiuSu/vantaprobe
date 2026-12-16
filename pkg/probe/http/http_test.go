package httpprobe_test

import (
	"context"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	httpprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/http"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestHTTPProber_HealthyAndPrivacyRedaction(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	srv := sim.StartHealthyHTTPSServer(t, bundle)

	p := &httpprobe.Prober{RootCAs: bundle.RootPool}
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "http",
		Target:   srv.URL,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected healthy HTTP probe, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.HTTP == nil || res.HTTP.StatusCode != 200 {
		t.Fatalf("expected HTTP 200, got %+v", res.HTTP)
	}
	if _, leaked := res.HTTP.SafeHeaders["Set-Cookie"]; leaked {
		t.Fatalf("privacy violation: Set-Cookie must never be stored in SafeHeaders")
	}
	if res.HTTP.SafeHeaders["Server"] != "vantaprobe-origin" {
		t.Fatalf("expected safe Server header captured, got %+v", res.HTTP.SafeHeaders)
	}
}

func TestHTTPProber_16KBStallDetected(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	srv := sim.Start16KBStallServer(t, bundle)

	p := &httpprobe.Prober{RootCAs: bundle.RootPool}
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "http",
		Target:   srv.URL,
		Timeout:  400 * time.Millisecond,
		HTTP: &model.HTTPRequestOptions{
			Check16KBStall: true,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("expected 16KB stall failure")
	}
	if res.ErrorCode != model.ErrHTTPBodyStall {
		t.Fatalf("expected %s, got %s (%s)", model.ErrHTTPBodyStall, res.ErrorCode, res.ErrorMessage)
	}
	if res.HTTP.StalledAtBytes < 14000 || res.HTTP.StalledAtBytes > 18000 {
		t.Fatalf("expected stall near 16KB, got %d bytes", res.HTTP.StalledAtBytes)
	}
}

func TestHTTPProber_WAFBlockDetected(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	srv := sim.StartWAFServer(t, bundle, 451)

	p := &httpprobe.Prober{RootCAs: bundle.RootPool}
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "http",
		Target:   srv.URL,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrHTTPBadStatus {
		t.Fatalf("expected %s, got success=%v code=%s", model.ErrHTTPBadStatus, res.Success, res.ErrorCode)
	}
	if res.HTTP.StatusCode != 451 || res.HTTP.SafeHeaders["Cf-Ray"] == "" {
		t.Fatalf("expected 451 and Cf-Ray captured, got %+v", res.HTTP)
	}
}

func TestHTTPProber_DNSTimingSeparationAndTCPFailure(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	srv := sim.StartHealthyHTTPSServer(t, bundle)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}

	p := &httpprobe.Prober{RootCAs: bundle.RootPool}

	// 1. Hostname target without ResolveIP should record DNS timing separately from TCP.
	hostURL := "https://localhost:" + u.Port() + "/health"
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "http",
		Target:    hostURL,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected success, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.HTTP.DNSMS <= 0 {
		t.Fatalf("expected positive DNSMS for hostname lookup, got %.3f", res.HTTP.DNSMS)
	}
	if res.HTTP.TCPMS <= 0 {
		t.Fatalf("expected positive TCPMS, got %.3f", res.HTTP.TCPMS)
	}

	// 2. Hostname target with ResolveIP pinned skips DNS lookup (DNSMS == 0).
	pinned, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "http",
		Target:    hostURL,
		ResolveIP: "127.0.0.1",
		Timeout:   2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !pinned.Success {
		t.Fatalf("expected pinned probe success, got %s: %s", pinned.ErrorCode, pinned.ErrorMessage)
	}
	if pinned.HTTP.DNSMS != 0 {
		t.Fatalf("expected DNSMS == 0 when ResolveIP is set, got %.3f", pinned.HTTP.DNSMS)
	}

	// 3. Closed local port should classify as TCP_CONN_REFUSED (not TLS/HTTP error).
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	failRes, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "http",
		Target:   "https://" + closedAddr + "/health",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if failRes.Success || failRes.ErrorCode != model.ErrTCPConnRefused {
		t.Fatalf("expected %s, got success=%v code=%s (%s)", model.ErrTCPConnRefused, failRes.Success, failRes.ErrorCode, failRes.ErrorMessage)
	}
}
