package httpprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

const (
	defaultMaxBodyBytes = 16 * 1024
	stallMaxBodyBytes   = 64 * 1024
)

// safeHeaderAllowlist defines non-sensitive diagnostic response headers safe to store in reports.
// Auth/session headers (Set-Cookie, Authorization, etc.) are intentionally excluded by default.
var safeHeaderAllowlist = []string{
	"Server",
	"Cf-Ray",
	"X-Cache",
	"Via",
	"Alt-Svc",
	"Content-Type",
	"Location",
	"X-Served-By",
	"X-Amz-Cf-Pop",
	"X-Amz-Cf-Id",
	"X-Edge-Location",
}

// Prober performs cold-start HTTP/HTTPS probes with full httptrace stage decomposition,
// optional IP pinning, safe edge-header extraction, and 16KB DPI stall detection.
type Prober struct {
	// RootCAs optionally overrides system root CAs (primarily used in tests).
	RootCAs *x509.CertPool
}

// New creates a new HTTP/HTTPS prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "http"
}

// Probe executes an HTTP/HTTPS request and records per-stage timings and stall evidence.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	rawURL := strings.TrimSpace(req.Target)
	if rawURL == "" {
		return nil, fmt.Errorf("http probe target is empty")
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("invalid http target %q", req.Target)
	}

	opts := req.HTTP
	if opts == nil {
		opts = &model.HTTPRequestOptions{}
	}
	method := opts.Method
	if method == "" {
		method = http.MethodGet
	}

	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		if opts.Check16KBStall {
			maxBody = stallMaxBodyBytes
		} else {
			maxBody = defaultMaxBodyBytes
		}
	}

	timeout := probe.EffectiveTimeout(req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	details := &model.HTTPDetails{
		URL:    rawURL,
		Method: method,
	}
	res := &model.ProbeResult{
		Protocol:  p.Name(),
		Target:    rawURL,
		IPVersion: req.IPVersion,
		Timestamp: start.UTC(),
		HTTP:      details,
	}

	// Stage timestamps captured via httptrace.
	var (
		dnsStart, dnsDone   time.Time
		connStart, connDone time.Time
		tlsStart, tlsDone   time.Time
		wroteReq, firstByte time.Time
		dialedIP            string
		dialedVer           model.IPVersion
		tlsHandshakeFailed  bool
	)

	dialer := &net.Dialer{
		Timeout:       timeout,
		FallbackDelay: -1,
	}

	transport := &http.Transport{
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{
			ServerName:         parsedURL.Hostname(),
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.InsecureSkipVerify,
			RootCAs:            p.RootCAs,
		},
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			ipStr, ipVer, resErr := probe.ResolveOneIP(dctx, host, req.ResolveIP, req.IPVersion)
			if resErr != nil {
				return nil, resErr
			}
			dialedIP = ipStr
			dialedVer = ipVer
			dialNet := "tcp4"
			if ipVer == model.IPVersion6 {
				dialNet = "tcp6"
			}
			conn, dialErr := dialer.DialContext(dctx, dialNet, net.JoinHostPort(ipStr, portStr))
			if dialErr != nil {
				return nil, dialErr
			}
			details.RemoteAddr = conn.RemoteAddr().String()
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
	}
	if !opts.FollowRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	trace := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone:  func(httptrace.DNSDoneInfo) { dnsDone = time.Now() },
		ConnectStart: func(_, _ string) {
			connStart = time.Now()
		},
		ConnectDone: func(_, _ string, _ error) {
			connDone = time.Now()
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			tlsDone = time.Now()
			if err != nil {
				tlsHandshakeFailed = true
				return
			}
			if cs.Version != 0 {
				details.TLSVersion = probe.FormatTLSVersion(cs.Version)
			}
			if len(cs.PeerCertificates) > 0 {
				issuer := cs.PeerCertificates[0].Issuer.CommonName
				if issuer == "" {
					issuer = cs.PeerCertificates[0].Issuer.String()
				}
				details.CertIssuer = issuer
			}
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			wroteReq = time.Now()
		},
		GotFirstResponseByte: func() {
			firstByte = time.Now()
		},
	}

	httpReq, err := http.NewRequestWithContext(httptrace.WithClientTrace(probeCtx, trace), method, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build http request: %w", err)
	}
	httpReq.Header.Set("User-Agent", "VantaProbe/0.1")
	for k, v := range opts.Headers {
		httpReq.Header.Set(k, v)
	}

	httpResp, err := client.Do(httpReq)
	fillTraceTimings(details, dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone, wroteReq, firstByte)
	if dialedIP != "" {
		res.ResolvedIP = dialedIP
		res.IPVersion = dialedVer
	}

	if err != nil {
		res.DurationMS = probe.DurationMS(time.Since(start))
		details.TotalMS = res.DurationMS
		res.Success = false
		res.ErrorCode = classifyHTTPDoError(err, !connDone.IsZero(), tlsHandshakeFailed, !wroteReq.IsZero())
		res.ErrorMessage = err.Error()
		return res, nil
	}
	defer httpResp.Body.Close()

	details.Proto = httpResp.Proto
	details.StatusCode = httpResp.StatusCode
	details.SafeHeaders = extractSafeHeaders(httpResp.Header)

	// Read response body up to maxBody to measure throughput and detect mid-stream DPI stalls (~16KB cap).
	bodyStart := time.Now()
	bytesRead, readErr := readLimitedBody(httpResp.Body, maxBody)
	bodyDur := time.Since(bodyStart)
	details.BodyMS = probe.DurationMS(bodyDur)
	details.BytesRead = bytesRead
	if bodyDur > 0 && bytesRead > 0 {
		details.ThroughputKBps = (float64(bytesRead) / 1024.0) / bodyDur.Seconds()
	}

	res.DurationMS = probe.DurationMS(time.Since(start))
	details.TotalMS = res.DurationMS

	if readErr != nil {
		res.Success = false
		if bytesRead > 0 {
			details.StalledAtBytes = bytesRead
			res.ErrorCode = model.ErrHTTPBodyStall
		} else if errors.Is(readErr, context.DeadlineExceeded) {
			res.ErrorCode = model.ErrHTTPTTFBTimeout
		} else {
			res.ErrorCode = model.ErrHTTPFailed
		}
		res.ErrorMessage = readErr.Error()
		return res, nil
	}

	if !isExpectedStatus(httpResp.StatusCode, opts.ExpectedStatuses) {
		res.Success = false
		res.ErrorCode = model.ErrHTTPBadStatus
		res.ErrorMessage = fmt.Sprintf("unexpected HTTP status %d", httpResp.StatusCode)
		return res, nil
	}

	res.Success = true
	return res, nil
}

func fillTraceTimings(details *model.HTTPDetails, dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone, wroteReq, firstByte time.Time) {
	if !dnsStart.IsZero() && !dnsDone.IsZero() {
		details.DNSMS = probe.DurationMS(dnsDone.Sub(dnsStart))
	}
	if !connStart.IsZero() && !connDone.IsZero() {
		details.TCPMS = probe.DurationMS(connDone.Sub(connStart))
	}
	if !tlsStart.IsZero() && !tlsDone.IsZero() {
		details.TLSMS = probe.DurationMS(tlsDone.Sub(tlsStart))
	}
	if !wroteReq.IsZero() && !firstByte.IsZero() {
		details.TTFBMS = probe.DurationMS(firstByte.Sub(wroteReq))
	}
}

func readLimitedBody(r io.Reader, limit int64) (int64, error) {
	buf := make([]byte, 4096)
	var total int64
	for total < limit {
		toRead := int64(len(buf))
		if rem := limit - total; rem < toRead {
			toRead = rem
		}
		n, err := r.Read(buf[:toRead])
		if n > 0 {
			total += int64(n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

func extractSafeHeaders(h http.Header) map[string]string {
	out := make(map[string]string)
	for _, key := range safeHeaderAllowlist {
		if val := h.Get(key); val != "" {
			out[key] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isExpectedStatus(code int, expected []int) bool {
	if len(expected) > 0 {
		return slices.Contains(expected, code)
	}
	return code >= 200 && code < 400
}

func classifyHTTPDoError(err error, tcpConnected, tlsFailed, wroteReq bool) model.ErrorCode {
	if tlsFailed {
		return probe.ClassifyTLSError(err)
	}
	if !tcpConnected {
		return probe.ClassifyTCPDialError(err)
	}
	if wroteReq {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return model.ErrHTTPTTFBTimeout
		}
	}
	// If TLS failed before TLSHandshakeDone fired (e.g., immediate RST/EOF), check TLS error taxonomy.
	if tlsCode := probe.ClassifyTLSError(err); tlsCode == model.ErrTLSHandshakeRST || tlsCode == model.ErrTLSHandshakeEOF || tlsCode == model.ErrTLSCertInvalid {
		return tlsCode
	}
	if tcpCode := probe.ClassifyTCPDialError(err); tcpCode != model.ErrTCPFailed {
		return tcpCode
	}
	return model.ErrHTTPFailed
}
