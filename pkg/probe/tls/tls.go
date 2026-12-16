package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Prober performs staged TCP + TLS handshake probing with certificate SPKI inspection
// and optional SNI/DPI differential testing.
type Prober struct {
	// RootCAs optionally overrides system root CAs (primarily used in tests).
	RootCAs *x509.CertPool
}

// New creates a new TLS/DPI prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "tls"
}

// Probe performs an explicit TCP dial followed by a TLS handshake so TCP reachability
// and TLS/DPI interference are cleanly separated. When ControlSNI is set, it also probes
// the exact same resolved IP with a neutral SNI to detect TSPU/DPI SNI-based RST or drop.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	defaultPort := req.Port
	if defaultPort <= 0 {
		defaultPort = 443
	}
	host, port, err := probe.NormalizeHostPort(req.Target, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("tls probe target: %w", err)
	}

	opts := req.TLS
	if opts == nil {
		opts = &model.TLSRequestOptions{}
	}
	serverName := opts.ServerName
	if serverName == "" {
		serverName = host
	}

	timeout := probe.EffectiveTimeout(req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	details := &model.TLSDetails{
		ServerName: serverName,
	}
	res := &model.ProbeResult{
		Protocol:  p.Name(),
		Target:    net.JoinHostPort(host, strconv.Itoa(port)),
		IPVersion: req.IPVersion,
		Timestamp: start.UTC(),
		TLS:       details,
	}

	// 1. Resolve target IP.
	ipStr, ipVer, err := probe.ResolveOneIP(probeCtx, host, req.ResolveIP, req.IPVersion)
	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = false
		res.ErrorCode = probe.ClassifyDNSError(err)
		res.ErrorMessage = err.Error()
		return res, nil
	}
	res.ResolvedIP = ipStr
	res.IPVersion = ipVer

	network := "tcp4"
	if ipVer == model.IPVersion6 {
		network = "tcp6"
	}
	remoteAddr := net.JoinHostPort(ipStr, strconv.Itoa(port))
	details.RemoteAddr = remoteAddr

	// 2. Stage A: Explicit TCP dial (isolated from TLS handshake).
	dialer := &net.Dialer{
		Timeout:       timeout,
		FallbackDelay: -1,
	}
	tcpStart := time.Now()
	tcpConn, err := dialer.DialContext(probeCtx, network, remoteAddr)
	details.TCPConnectMS = probe.DurationMS(time.Since(tcpStart))
	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = false
		res.ErrorCode = probe.ClassifyTCPDialError(err)
		res.ErrorMessage = err.Error()
		return res, nil
	}

	// 3. Stage B: TLS handshake with certificate metadata capture + verification.
	var verifyErr error
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, // Manual VerifyConnection allows capturing cert info even on cert failure.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				verifyErr = fmt.Errorf("no peer certificates presented")
				if !opts.InsecureSkipVerify {
					return verifyErr
				}
				return nil
			}
			leaf := cs.PeerCertificates[0]
			if !opts.InsecureSkipVerify {
				intermediates := x509.NewCertPool()
				for _, cert := range cs.PeerCertificates[1:] {
					intermediates.AddCert(cert)
				}
				verifyOpts := x509.VerifyOptions{
					DNSName:       serverName,
					Roots:         p.RootCAs,
					Intermediates: intermediates,
					CurrentTime:   time.Now(),
				}
				if _, err := leaf.Verify(verifyOpts); err != nil {
					verifyErr = err
					return err
				}
			}
			return nil
		},
	}

	tlsConn := tls.Client(tcpConn, tlsCfg)
	hsStart := time.Now()
	hsErr := tlsConn.HandshakeContext(probeCtx)
	details.HandshakeMS = probe.DurationMS(time.Since(hsStart))

	cs := tlsConn.ConnectionState()
	populateTLSState(details, cs, opts.ExpectedSPKI, verifyErr == nil && hsErr == nil)
	_ = tlsConn.Close()

	// Check SPKI pin mismatch even if standard CA verification passed.
	var spkiErr error
	if hsErr == nil && opts.ExpectedSPKI != "" && details.SPKIMatch != nil && !*details.SPKIMatch {
		spkiErr = fmt.Errorf("certificate SPKI mismatch: got %s, expected %s", details.CertSPKISHA256, opts.ExpectedSPKI)
	}

	// 4. Optional Stage C: SNI/DPI Differential Check on the exact same IP:port.
	if opts.ControlSNI != "" {
		ctrlCtx, ctrlCancel := context.WithTimeout(ctx, timeout)
		details.ControlSNIResult = p.runControlSNI(ctrlCtx, network, remoteAddr, opts.ControlSNI, timeout)
		ctrlCancel()
	}

	res.DurationMS = probe.DurationMS(time.Since(start))

	if hsErr != nil {
		res.Success = false
		res.ErrorCode = probe.ClassifyTLSError(hsErr)
		res.ErrorMessage = hsErr.Error()
		return res, nil
	}
	if spkiErr != nil {
		res.Success = false
		res.ErrorCode = model.ErrTLSCertInvalid
		res.ErrorMessage = spkiErr.Error()
		return res, nil
	}

	res.Success = true
	return res, nil
}

func populateTLSState(details *model.TLSDetails, cs tls.ConnectionState, expectedSPKI string, verified bool) {
	if cs.Version != 0 {
		details.TLSVersion = probe.FormatTLSVersion(cs.Version)
	}
	if cs.CipherSuite != 0 {
		details.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	}
	details.ALPN = cs.NegotiatedProtocol
	details.CertVerified = verified

	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		details.CertSubject = leaf.Subject.CommonName
		if details.CertSubject == "" {
			details.CertSubject = leaf.Subject.String()
		}
		details.CertIssuer = leaf.Issuer.CommonName
		if details.CertIssuer == "" {
			details.CertIssuer = leaf.Issuer.String()
		}
		notAfter := leaf.NotAfter.UTC()
		details.CertNotAfter = &notAfter
		details.CertSPKISHA256 = probe.CertSPKISHA256(leaf)

		if expectedSPKI != "" {
			matched := strings.EqualFold(strings.TrimSpace(details.CertSPKISHA256), strings.TrimSpace(expectedSPKI))
			details.SPKIMatch = &matched
		}
	}
}

func (p *Prober) runControlSNI(ctx context.Context, network, remoteAddr, controlSNI string, timeout time.Duration) *model.SNICtrlDiff {
	diff := &model.SNICtrlDiff{
		ControlSNI: controlSNI,
	}
	dialer := &net.Dialer{
		Timeout:       timeout,
		FallbackDelay: -1,
	}
	conn, err := dialer.DialContext(ctx, network, remoteAddr)
	if err != nil {
		diff.TCPConnected = false
		diff.ErrorCode = probe.ClassifyTCPDialError(err)
		diff.ErrorMessage = err.Error()
		return diff
	}
	diff.TCPConnected = true

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         controlSNI,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Only testing whether middlebox drops/resets vs server responds.
	})
	defer tlsConn.Close()

	hsStart := time.Now()
	hsErr := tlsConn.HandshakeContext(ctx)
	diff.HandshakeMS = probe.DurationMS(time.Since(hsStart))
	if hsErr != nil {
		code := probe.ClassifyTLSError(hsErr)
		diff.ErrorCode = code
		diff.ErrorMessage = hsErr.Error()
		// A TLS alert from the origin (e.g., unrecognized_name / handshake_failure) means the server DID respond,
		// unlike an injected TCP RST / silent timeout / abrupt EOF.
		if code == model.ErrTLSFailed && strings.Contains(strings.ToLower(hsErr.Error()), "remote error: tls:") {
			diff.TLSResponded = true
		}
		return diff
	}

	diff.TLSResponded = true
	return diff
}
