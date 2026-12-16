package quicprobe_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	quicprobe "github.com/ChengJiuSu/vantaprobe/pkg/probe/quic"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestQUICProber_HealthyHTTP3(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"h3.game.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	ip, port := sim.StartQUICHTTP3Server(t, bundle, 200)

	p := &quicprobe.Prober{RootCAs: bundle.RootPool}
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "quic",
		Target:    "h3.game.test",
		Port:      port,
		ResolveIP: ip,
		Timeout:   3 * time.Second,
		QUIC: &model.QUICRequestOptions{
			ServerName: "h3.game.test",
			HTTP3Path:  "/health",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected healthy QUIC/H3 probe, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.QUIC.HTTP3StatusCode != 200 || res.QUIC.ALPN != "h3" {
		t.Fatalf("unexpected QUIC details: %+v", res.QUIC)
	}
	if _, leaked := res.QUIC.SafeHeaders["Set-Cookie"]; leaked {
		t.Fatalf("privacy violation: Set-Cookie must not be stored")
	}
	if res.QUIC.SafeHeaders["Server"] != "vantaprobe-h3" {
		t.Fatalf("expected Server header captured, got %+v", res.QUIC.SafeHeaders)
	}
}

func TestQUICProber_UDPBlockedTimeout(t *testing.T) {
	// Blackhole UDP listener drops all QUIC Initial packets.
	ip, port := sim.StartUDPFaultSimulator(t, sim.UDPFaultConfig{DropEveryN: 1})

	p := quicprobe.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "quic",
		Target:    "blocked-h3.game.test",
		Port:      port,
		ResolveIP: ip,
		Timeout:   400 * time.Millisecond,
		QUIC: &model.QUICRequestOptions{
			InsecureSkipVerify: true,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success || res.ErrorCode != model.ErrUDPTimeout {
		t.Fatalf("expected %s, got success=%v code=%s (%s)", model.ErrUDPTimeout, res.Success, res.ErrorCode, res.ErrorMessage)
	}
}

func TestQUICProber_HTTP3BodyTimeoutReportsFailure(t *testing.T) {
	bundle := sim.GenerateCertBundle(t, []string{"h3-stall.game.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("PARTIAL")) // 7 bytes then stall forever
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	})

	srv := &http3.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{bundle.TLSCert},
			NextProtos:   []string{http3.NextProtoH3},
			MinVersion:   tls.VersionTLS13,
		},
	}
	go func() { _ = srv.Serve(pc) }()
	defer func() {
		_ = srv.Close()
		_ = pc.Close()
	}()

	port := pc.LocalAddr().(*net.UDPAddr).Port
	p := &quicprobe.Prober{RootCAs: bundle.RootPool}
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "quic",
		Target:    "h3-stall.game.test",
		Port:      port,
		ResolveIP: "127.0.0.1",
		Timeout:   400 * time.Millisecond,
		QUIC:      &model.QUICRequestOptions{ServerName: "h3-stall.game.test"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("expected HTTP/3 body stall failure, got success=true (bytes=%d)", res.QUIC.BytesRead)
	}
	if res.ErrorCode != model.ErrHTTPBodyStall || res.QUIC.BytesRead != 7 {
		t.Fatalf("expected %s with 7 bytes read, got code=%s bytes=%d err=%s",
			model.ErrHTTPBodyStall, res.ErrorCode, res.QUIC.BytesRead, res.ErrorMessage)
	}
}
