package tls_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	tlsprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/tls"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestTLSProber_DPISNIRSTDifferential(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"blocked-login.game.test", "control.game.test"}, []net.IP{net.ParseIP("127.0.0.1")})
	host, port := sim.StartSNIDPISimulator(t, []string{"blocked-login.game.test"}, bundle)

	p := &tlsprobe.Prober{RootCAs: bundle.RootPool}
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "tls",
		Target:    "blocked-login.game.test",
		Port:      port,
		ResolveIP: host,
		Timeout:   2 * time.Second,
		TLS: &model.TLSRequestOptions{
			ServerName: "blocked-login.game.test",
			ControlSNI: "control.game.test",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("expected TLS DPI RST failure")
	}
	if res.ErrorCode != model.ErrTLSHandshakeRST && res.ErrorCode != model.ErrTLSHandshakeEOF {
		t.Fatalf("expected RST/EOF error code, got %s (%s)", res.ErrorCode, res.ErrorMessage)
	}
	if res.TLS == nil || res.TLS.ControlSNIResult == nil {
		t.Fatalf("expected control SNI differential result")
	}
	if !res.TLS.ControlSNIResult.TCPConnected || !res.TLS.ControlSNIResult.TLSResponded {
		t.Fatalf("expected control SNI to succeed on same IP, got %+v", res.TLS.ControlSNIResult)
	}
}

func TestTLSProber_HealthyAndSPKIPin(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"login.game.test"}, []net.IP{net.ParseIP("127.0.0.1")})
	host, port := sim.StartSNIDPISimulator(t, nil, bundle)

	p := &tlsprobe.Prober{RootCAs: bundle.RootPool}

	// Matching SPKI succeeds.
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "tls",
		Target:    "login.game.test",
		Port:      port,
		ResolveIP: host,
		Timeout:   2 * time.Second,
		TLS: &model.TLSRequestOptions{
			ServerName:   "login.game.test",
			ExpectedSPKI: bundle.SPKI,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected healthy TLS probe, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.TLS.SPKIMatch == nil || !*res.TLS.SPKIMatch {
		t.Fatalf("expected SPKIMatch=true")
	}

	// Mismatched SPKI flags TLS_CERT_INVALID (MITM detection).
	badRes, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "tls",
		Target:    "login.game.test",
		Port:      port,
		ResolveIP: host,
		Timeout:   2 * time.Second,
		TLS: &model.TLSRequestOptions{
			ServerName:   "login.game.test",
			ExpectedSPKI: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if badRes.Success || badRes.ErrorCode != model.ErrTLSCertInvalid {
		t.Fatalf("expected %s on SPKI mismatch, got success=%v code=%s", model.ErrTLSCertInvalid, badRes.Success, badRes.ErrorCode)
	}
}
