package sim

import (
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// UDPFaultConfig controls deterministic pure-Go UDP fault injection.
type UDPFaultConfig struct {
	// DropEveryN drops every N-th received packet (1 = 100% drop, 3 = ~33% loss, 0 = no drop).
	DropEveryN int
	// JitterDelay adds delay to even-numbered packets to create measurable RFC 3550 jitter.
	JitterDelay time.Duration
	// ReorderPair holds packet #2 briefly and echoes packet #3 first to trigger out-of-order detection.
	ReorderPair bool
	// CustomResponse overrides echo behavior with a fixed response payload (for game handshake tests).
	CustomResponse []byte
}

// StartUDPFaultSimulator starts a local UDP4 echo/fault-injection server on 127.0.0.1:0.
func StartUDPFaultSimulator(t testing.TB, cfg UDPFaultConfig) (string, int) {
	t.Helper()

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp fault simulator: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		var (
			pktNum   int
			heldData []byte
			heldAddr *net.UDPAddr
		)
		for {
			n, addr, rErr := pc.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			pktNum++
			if cfg.DropEveryN > 0 && pktNum%cfg.DropEveryN == 0 {
				continue
			}

			reply := make([]byte, n)
			copy(reply, buf[:n])
			if len(cfg.CustomResponse) > 0 {
				reply = cfg.CustomResponse
			}

			if cfg.ReorderPair && pktNum == 2 {
				heldData = reply
				heldAddr = addr
				continue
			}

			if cfg.JitterDelay > 0 && pktNum%2 == 0 {
				go func(data []byte, dst *net.UDPAddr) {
					time.Sleep(cfg.JitterDelay)
					_, _ = pc.WriteToUDP(data, dst)
				}(reply, addr)
			} else {
				_, _ = pc.WriteToUDP(reply, addr)
			}

			if cfg.ReorderPair && heldData != nil && pktNum >= 3 {
				_, _ = pc.WriteToUDP(heldData, heldAddr)
				heldData = nil
				heldAddr = nil
			}
		}
	}()

	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port
}

// StartQUICHTTP3Server launches a local pure-Go QUIC/HTTP3 server on 127.0.0.1:0.
func StartQUICHTTP3Server(t testing.TB, bundle *TestCertBundle, statusCode int) (string, int) {
	t.Helper()

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen quic udp: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "vantaprobe-h3")
		w.Header().Set("CF-Ray", "h3-mock-SIN")
		w.Header().Set("Set-Cookie", "session=must-not-leak")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte("HTTP3-OK"))
	})

	srv := &http3.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{bundle.TLSCert},
			NextProtos:   []string{http3.NextProtoH3},
			MinVersion:   tls.VersionTLS13,
		},
	}

	go func() {
		_ = srv.Serve(pc)
	}()

	t.Cleanup(func() {
		_ = srv.Close()
		_ = pc.Close()
	})

	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port
}

// StartPMTUBlackholeEcho simulates a Path MTU blackhole on 127.0.0.1:0 by silently dropping
// UDP packets whose equivalent IPv4 MTU (payload + 28) exceeds maxAcceptMTU.
func StartPMTUBlackholeEcho(t testing.TB, maxAcceptMTU int) (string, int) {
	t.Helper()

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen pmtu echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	maxPayload := maxAcceptMTU - 28
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, rErr := pc.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n > maxPayload {
				// Simulate silent MTU blackhole drop (no ICMP Fragmentation Needed returned).
				continue
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()

	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), addr.Port
}
