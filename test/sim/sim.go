package sim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// TestCertBundle holds an in-memory CA and leaf certificate for zero-flake TLS tests.
type TestCertBundle struct {
	TLSCert  tls.Certificate
	RootPool *x509.CertPool
	Leaf     *x509.Certificate
	SPKI     string
}

// GenerateCertBundle creates a self-signed CA and leaf certificate valid for the given DNS names and IPs.
func GenerateCertBundle(t testing.TB, dnsNames []string, ips []net.IP) *TestCertBundle {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "VantaProbe Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return &TestCertBundle{
		TLSCert: tls.Certificate{
			Certificate: [][]byte{leafDER, caDER},
			PrivateKey:  leafKey,
			Leaf:        leafCert,
		},
		RootPool: pool,
		Leaf:     leafCert,
		SPKI:     probe.CertSPKISHA256(leafCert),
	}
}

// StartSNIDPISimulator starts a pure-Go TCP listener on 127.0.0.1:0 that inspects the TLS ClientHello SNI.
// If the SNI matches blockedSNIs, it sends an immediate TCP RST (SetLinger(0) + Close), simulating RU TSPU DPI.
// Otherwise it completes a normal TLS handshake using bundle.TLSCert.
func StartSNIDPISimulator(t testing.TB, blockedSNIs []string, bundle *TestCertBundle) (host string, port int) {
	t.Helper()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dpi simulator: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleDPIConn(conn, blockedSNIs, bundle.TLSCert)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port
}

func handleDPIConn(conn net.Conn, blockedSNIs []string, cert tls.Certificate) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	// Read TLS record header (5 bytes) + payload.
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return
	}
	payload := make([]byte, recLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	sni := extractClientHelloSNI(payload)
	if sni != "" && slices.Contains(blockedSNIs, strings.ToLower(sni)) {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // Forces kernel TCP RST instead of graceful FIN.
		}
		return
	}

	raw := append(hdr, payload...)
	replay := &prefixConn{
		Conn:   conn,
		reader: io.MultiReader(bytes.NewReader(raw), conn),
	}
	tlsConn := tls.Server(replay, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	// Hold open briefly or serve a simple HTTP 200 if client writes HTTP.
	_ = tlsConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1024)
	if n, err := tlsConn.Read(buf); err == nil && n > 0 {
		_, _ = tlsConn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
	}
	_ = tlsConn.Close()
}

type prefixConn struct {
	net.Conn
	reader io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.reader.Read(b)
}

// extractClientHelloSNI parses the SNI extension (0x0000) from a TLS handshake ClientHello payload.
func extractClientHelloSNI(handshake []byte) string {
	// Handshake header: type(1)=0x01, len(3)
	if len(handshake) < 42 || handshake[0] != 0x01 {
		return ""
	}
	pos := 4 + 2 + 32 // skip type+len, client_version(2), random(32)
	if pos >= len(handshake) {
		return ""
	}
	// Session ID
	sidLen := int(handshake[pos])
	pos += 1 + sidLen
	if pos+2 > len(handshake) {
		return ""
	}
	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(handshake[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(handshake) {
		return ""
	}
	// Compression methods
	compLen := int(handshake[pos])
	pos += 1 + compLen
	if pos+2 > len(handshake) {
		return ""
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(handshake[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(handshake) {
		end = len(handshake)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(handshake[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(handshake[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name extension
			nameType := handshake[pos+2]
			nameLen := int(binary.BigEndian.Uint16(handshake[pos+3 : pos+5]))
			if nameType == 0x00 && 5+nameLen <= extLen {
				return string(handshake[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

// Start16KBStallServer launches a local HTTPS server that delivers 16KB rapidly and then stalls
// until the client cancels/times out, simulating RU TSPU 16KB DPI throttling.
func Start16KBStallServer(t testing.TB, bundle *TestCertBundle) *httptest.Server {
	t.Helper()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", "65536")
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("CF-Ray", "mock-16kb-stall-FRA")
		w.WriteHeader(http.StatusOK)

		chunk := bytes.Repeat([]byte("A"), 16384)
		_, _ = w.Write(chunk)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// StartWAFServer launches a local HTTPS server returning a WAF/Geo-block status with CDN headers
// and a Set-Cookie header to verify privacy redaction.
func StartWAFServer(t testing.TB, bundle *TestCertBundle, statusCode int) *httptest.Server {
	t.Helper()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("CF-Ray", "89abc123def-DME")
		w.Header().Set("Set-Cookie", "session_token=super-secret-value; HttpOnly")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte("Access denied by edge WAF"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// StartHealthyHTTPSServer launches a local healthy HTTPS server with custom payload and headers.
func StartHealthyHTTPSServer(t testing.TB, bundle *TestCertBundle) *httptest.Server {
	t.Helper()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "vantaprobe-origin")
		w.Header().Set("X-Cache", "HIT")
		w.Header().Set("Set-Cookie", "auth=must-be-redacted")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("OK"), 128))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{bundle.TLSCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// StartMockDNSServer runs a local UDP DNS server returning configured A/AAAA records or RCODEs.
func StartMockDNSServer(t testing.TB, records map[string][]string, rcodes map[string]int) string {
	t.Helper()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns: %v", err)
	}

	mux := mdns.NewServeMux()
	mux.HandleFunc(".", func(w mdns.ResponseWriter, req *mdns.Msg) {
		resp := buildMockDNSResponse(req, records, rcodes)
		_ = w.WriteMsg(resp)
	})

	srv := &mdns.Server{
		PacketConn: pc,
		Handler:    mux,
	}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }

	go func() {
		_ = srv.ActivateAndServe()
	}()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })

	return pc.LocalAddr().String()
}

// StartMockDoHServer runs a local RFC 8484 DoH endpoint returning wire-format DNS answers.
func StartMockDoHServer(t testing.TB, records map[string][]string, rcodes map[string]int) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		req := new(mdns.Msg)
		if err := req.Unpack(wire); err != nil {
			http.Error(w, "bad dns wire", http.StatusBadRequest)
			return
		}
		resp := buildMockDNSResponse(req, records, rcodes)
		out, err := resp.Pack()
		if err != nil {
			http.Error(w, "pack error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func buildMockDNSResponse(req *mdns.Msg, records map[string][]string, rcodes map[string]int) *mdns.Msg {
	resp := new(mdns.Msg)
	resp.SetReply(req)
	if len(req.Question) == 0 {
		return resp
	}
	q := req.Question[0]
	host := strings.ToLower(strings.TrimSuffix(q.Name, "."))

	if rc, ok := rcodes[host]; ok {
		resp.Rcode = rc
		return resp
	}

	ips := records[host]
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		if q.Qtype == mdns.TypeA && ip.To4() != nil {
			rr, err := mdns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, ip.To4().String()))
			if err == nil {
				resp.Answer = append(resp.Answer, rr)
			}
		} else if q.Qtype == mdns.TypeAAAA && ip.To4() == nil {
			rr, err := mdns.NewRR(fmt.Sprintf("%s 60 IN AAAA %s", q.Name, ip.String()))
			if err == nil {
				resp.Answer = append(resp.Answer, rr)
			}
		}
	}
	return resp
}
