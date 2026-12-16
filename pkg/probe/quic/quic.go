package quicprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

var safeH3Headers = []string{
	"Server",
	"Cf-Ray",
	"X-Cache",
	"Via",
	"Alt-Svc",
	"Content-Type",
	"Location",
	"X-Served-By",
	"X-Amz-Cf-Pop",
}

// Prober performs QUIC and HTTP/3 connectivity probes with optional IP pinning.
type Prober struct {
	// RootCAs optionally overrides system root CAs (primarily used in tests).
	RootCAs *x509.CertPool
}

// New creates a new QUIC / HTTP/3 prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "quic"
}

// Probe establishes a QUIC handshake and performs an HTTP/3 GET request, isolating UDP-443/QUIC
// blocks (common on RU ISPs and restrictive networks) from TCP/H2 reachability.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	opts := req.QUIC
	if opts == nil {
		opts = &model.QUICRequestOptions{}
	}

	rawTarget := strings.TrimSpace(req.Target)
	if rawTarget == "" {
		return nil, fmt.Errorf("quic probe target is empty")
	}

	var (
		host      string
		port      int
		targetURL string
		err       error
	)

	if strings.Contains(rawTarget, "://") {
		u, parseErr := url.Parse(rawTarget)
		if parseErr != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("invalid quic target url %q", rawTarget)
		}
		host = u.Hostname()
		if pStr := u.Port(); pStr != "" {
			port, err = strconv.Atoi(pStr)
			if err != nil || port <= 0 || port > 65535 {
				return nil, fmt.Errorf("invalid quic port %q", pStr)
			}
		} else if req.Port > 0 {
			port = req.Port
		} else {
			port = 443
		}
		targetURL = rawTarget
	} else {
		defPort := req.Port
		if defPort <= 0 {
			defPort = 443
		}
		host, port, err = probe.NormalizeHostPort(rawTarget, defPort)
		if err != nil {
			return nil, fmt.Errorf("quic probe target: %w", err)
		}
		path := opts.HTTP3Path
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		targetURL = fmt.Sprintf("https://%s%s", net.JoinHostPort(host, strconv.Itoa(port)), path)
	}

	serverName := opts.ServerName
	if serverName == "" {
		serverName = host
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{http3.NextProtoH3}
	}

	timeout := probe.EffectiveTimeout(req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	safeURL := probe.SanitizeURL(targetURL)
	details := &model.QUICDetails{
		URL:        safeURL,
		ServerName: serverName,
	}
	res := &model.ProbeResult{
		Protocol:  p.Name(),
		Target:    safeURL,
		IPVersion: req.IPVersion,
		Timestamp: start.UTC(),
		QUIC:      details,
	}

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

	remoteAddr := net.JoinHostPort(ipStr, strconv.Itoa(port))
	details.RemoteAddr = remoteAddr

	var (
		mu         sync.Mutex
		hsMS       float64
		tlsVer     string
		negALPN    string
		certIssuer string
	)

	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         serverName,
			NextProtos:         alpn,
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: opts.InsecureSkipVerify,
			RootCAs:            p.RootCAs,
		},
		QUICConfig: &quic.Config{
			HandshakeIdleTimeout: timeout,
			MaxIdleTimeout:       timeout,
		},
		Dial: func(dctx context.Context, _ string, tlsCfg *tls.Config, qCfg *quic.Config) (*quic.Conn, error) {
			hsStart := time.Now()
			qconn, dErr := quic.DialAddr(dctx, remoteAddr, tlsCfg, qCfg)
			if dErr != nil {
				return nil, dErr
			}
			cs := qconn.ConnectionState().TLS
			mu.Lock()
			hsMS = probe.DurationMS(time.Since(hsStart))
			if cs.Version != 0 {
				tlsVer = probe.FormatTLSVersion(cs.Version)
			}
			negALPN = cs.NegotiatedProtocol
			if len(cs.PeerCertificates) > 0 {
				issuer := cs.PeerCertificates[0].Issuer.CommonName
				if issuer == "" {
					issuer = cs.PeerCertificates[0].Issuer.String()
				}
				certIssuer = issuer
			}
			mu.Unlock()
			return qconn, nil
		},
	}
	defer tr.Close()

	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build http3 request: %w", err)
	}
	httpReq.Header.Set("User-Agent", "VantaProbe/0.2")

	reqStart := time.Now()
	httpResp, err := client.Do(httpReq)
	ttfbDur := time.Since(reqStart)

	mu.Lock()
	details.HandshakeMS = hsMS
	details.TLSVersion = tlsVer
	details.ALPN = negALPN
	details.CertIssuer = certIssuer
	mu.Unlock()

	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		res.Success = false
		res.ErrorCode = classifyQUICError(err)
		res.ErrorMessage = probe.SanitizeTextURLs(err.Error())
		return res, nil
	}
	defer httpResp.Body.Close()

	details.TTFBMS = probe.DurationMS(ttfbDur)
	details.HTTP3StatusCode = httpResp.StatusCode
	details.SafeHeaders = extractSafeH3Headers(httpResp.Header)

	n, readErr := io.Copy(io.Discard, io.LimitReader(httpResp.Body, 16*1024))
	details.BytesRead = n
	res.DurationMS = probe.DurationMS(time.Since(start))

	if readErr != nil {
		res.Success = false
		if n > 0 {
			res.ErrorCode = model.ErrHTTPBodyStall
		} else {
			res.ErrorCode = model.ErrHTTPTTFBTimeout
		}
		res.ErrorMessage = probe.SanitizeTextURLs(readErr.Error())
		return res, nil
	}

	if !isExpectedH3Status(httpResp.StatusCode, opts.ExpectedStatuses) {
		res.Success = false
		res.ErrorCode = model.ErrHTTPBadStatus
		res.ErrorMessage = fmt.Sprintf("unexpected HTTP/3 status %d", httpResp.StatusCode)
		return res, nil
	}

	res.Success = true
	return res, nil
}

func extractSafeH3Headers(h http.Header) map[string]string {
	out := make(map[string]string)
	for _, k := range safeH3Headers {
		if v := h.Get(k); v != "" {
			if strings.EqualFold(k, "Location") {
				v = probe.SanitizeURL(v)
			}
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isExpectedH3Status(code int, expected []int) bool {
	if len(expected) > 0 {
		return slices.Contains(expected, code)
	}
	return code >= 200 && code < 400
}

func classifyQUICError(err error) model.ErrorCode {
	if tlsCode := probe.ClassifyTLSError(err); tlsCode == model.ErrTLSCertInvalid {
		return model.ErrTLSCertInvalid
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "no recent network activity") {
		return model.ErrUDPTimeout
	}
	return model.ErrUDPTimeout
}
