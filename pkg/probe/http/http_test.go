package httpprobe_test

import (
	"context"
	"net"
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
