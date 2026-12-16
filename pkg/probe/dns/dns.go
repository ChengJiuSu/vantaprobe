package dns

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Prober performs DNS resolution probes with optional local-vs-control poisoning comparison.
type Prober struct {
	// HTTPClient is optional; used for DoH (RFC 8484) queries.
	HTTPClient *http.Client
}

// New creates a new DNS prober.
func New() *Prober {
	return &Prober{}
}

// Name returns the canonical protocol identifier.
func (p *Prober) Name() string {
	return "dns"
}

// Probe queries the local/configured resolver and optionally a control resolver (UDP/TCP or DoH)
// to detect DNS poisoning, hijacking, NXDOMAIN spoofing, or sinkhole IPs.
func (p *Prober) Probe(ctx context.Context, req model.ProbeRequest) (*model.ProbeResult, error) {
	host, _, err := probe.NormalizeHostPort(req.Target, 53)
	if err != nil {
		return nil, fmt.Errorf("dns probe target: %w", err)
	}
	host = strings.TrimSuffix(host, ".")

	opts := req.DNS
	if opts == nil {
		opts = &model.DNSRequestOptions{}
	}
	recTypes := opts.RecordTypes
	if len(recTypes) == 0 {
		switch req.IPVersion {
		case model.IPVersion4:
			recTypes = []string{"A"}
		case model.IPVersion6:
			recTypes = []string{"AAAA"}
		default:
			recTypes = []string{"A", "AAAA"}
		}
	}

	timeout := probe.EffectiveTimeout(req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	details := &model.DNSDetails{
		QueryHost:     host,
		LocalResolver: "system",
	}
	if opts.Resolver != "" {
		details.LocalResolver = probe.SanitizeURL(opts.Resolver)
	}

	res := &model.ProbeResult{
		Protocol:  p.Name(),
		Target:    host,
		IPVersion: req.IPVersion,
		Timestamp: start.UTC(),
		DNS:       details,
	}

	// 1. Query primary (local/ISP) resolver.
	localStart := time.Now()
	localOutcome := p.queryResolver(probeCtx, host, opts.Resolver, opts.UseTCP, recTypes, timeout)
	details.LocalDurationMS = probe.DurationMS(time.Since(localStart))
	details.LocalAnswers = localOutcome.records
	details.LocalIPs = localOutcome.ips
	details.LocalRCode = localOutcome.rcode
	details.CNAMEChain = localOutcome.cnames
	details.LocalError = localOutcome.errCode

	if len(details.LocalIPs) > 0 {
		res.ResolvedIP = details.LocalIPs[0]
		res.IPVersion = probe.DetectIPVersion(res.ResolvedIP)
	}

	// 2. Query control resolver (DoH or explicit DNS server) if configured.
	if opts.ControlDoHURL != "" || opts.ControlResolver != "" {
		ctrlStart := time.Now()
		var ctrlOutcome queryOutcome
		if opts.ControlDoHURL != "" {
			details.ControlResolver = probe.SanitizeURL(opts.ControlDoHURL)
			ctrlOutcome = p.queryDoH(probeCtx, host, opts.ControlDoHURL, recTypes, timeout)
		} else {
			details.ControlResolver = probe.SanitizeURL(opts.ControlResolver)
			ctrlOutcome = p.queryResolver(probeCtx, host, opts.ControlResolver, opts.UseTCP, recTypes, timeout)
		}
		details.ControlDurationMS = probe.DurationMS(time.Since(ctrlStart))
		details.ControlAnswers = ctrlOutcome.records
		details.ControlIPs = ctrlOutcome.ips
		details.ControlRCode = ctrlOutcome.rcode
		details.ControlError = ctrlOutcome.errCode

		evaluateDivergence(details)
	} else {
		// Even without a control resolver, flag obvious sinkhole/unspecified IPs for non-localhost domains.
		if !isLocalhostName(host) {
			for _, ipStr := range details.LocalIPs {
				if isSinkholeIP(ipStr) {
					details.HasSinkholeIP = true
					break
				}
			}
		}
	}

	res.DurationMS = probe.DurationMS(time.Since(start))

	if localOutcome.err != nil && len(details.LocalIPs) == 0 {
		res.Success = false
		res.ErrorCode = localOutcome.errCode
		res.ErrorMessage = probe.SanitizeTextURLs(localOutcome.err.Error())
		return res, nil
	}

	if len(details.LocalIPs) == 0 {
		res.Success = false
		if details.LocalRCode == "NXDOMAIN" {
			res.ErrorCode = model.ErrDNSNXDomain
			res.ErrorMessage = fmt.Sprintf("NXDOMAIN for %s", host)
		} else if details.LocalRCode == "SERVFAIL" || details.LocalRCode == "REFUSED" {
			res.ErrorCode = model.ErrDNSServFail
			res.ErrorMessage = fmt.Sprintf("%s for %s", details.LocalRCode, host)
		} else {
			res.ErrorCode = model.ErrDNSFailed
			res.ErrorMessage = fmt.Sprintf("no IP records returned for %s (rcode=%s)", host, details.LocalRCode)
		}
		return res, nil
	}

	res.Success = true
	return res, nil
}

type queryOutcome struct {
	records []model.DNSRecord
	ips     []string
	cnames  []string
	rcode   string
	errCode model.ErrorCode
	err     error
}

func (p *Prober) queryResolver(ctx context.Context, host, resolver string, useTCP bool, recTypes []string, timeout time.Duration) queryOutcome {
	if resolver == "" {
		return p.querySystem(ctx, host, recTypes)
	}

	addr := resolver
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "53")
	}

	netProto := "udp"
	if useTCP {
		netProto = "tcp"
	}
	client := &mdns.Client{
		Net:     netProto,
		Timeout: timeout,
	}

	var out queryOutcome
	var firstErr error
	for _, rt := range recTypes {
		qtype, ok := parseQType(rt)
		if !ok {
			continue
		}
		msg := new(mdns.Msg)
		msg.SetQuestion(mdns.Fqdn(host), qtype)
		msg.RecursionDesired = true

		resp, _, err := client.ExchangeContext(ctx, msg, addr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
				out.errCode = probe.ClassifyDNSError(err)
			}
			continue
		}
		if resp == nil {
			continue
		}
		rcodeStr := mdns.RcodeToString[resp.Rcode]
		if out.rcode == "" || resp.Rcode == mdns.RcodeSuccess {
			out.rcode = rcodeStr
		}
		if resp.Rcode == mdns.RcodeNameError && out.errCode == model.ErrNone {
			out.errCode = model.ErrDNSNXDomain
		} else if (resp.Rcode == mdns.RcodeServerFailure || resp.Rcode == mdns.RcodeRefused) && out.errCode == model.ErrNone {
			out.errCode = model.ErrDNSServFail
		}
		collectAnswers(resp.Answer, &out)
	}

	if len(out.ips) == 0 && firstErr != nil {
		out.err = firstErr
	}
	return out
}

func (p *Prober) querySystem(ctx context.Context, host string, recTypes []string) queryOutcome {
	var out queryOutcome
	var firstErr error
	for _, rt := range recTypes {
		var network string
		switch strings.ToUpper(rt) {
		case "A":
			network = "ip4"
		case "AAAA":
			network = "ip6"
		default:
			continue
		}
		ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
		if err != nil {
			if firstErr == nil {
				firstErr = err
				out.errCode = probe.ClassifyDNSError(err)
			}
			continue
		}
		out.rcode = "NOERROR"
		for _, ip := range ips {
			ipStr := ip.String()
			out.records = append(out.records, model.DNSRecord{
				Type:  strings.ToUpper(rt),
				Value: ipStr,
			})
			if !slices.Contains(out.ips, ipStr) {
				out.ips = append(out.ips, ipStr)
			}
		}
	}
	if len(out.ips) == 0 && firstErr != nil {
		out.err = firstErr
		if out.errCode == model.ErrDNSNXDomain {
			out.rcode = "NXDOMAIN"
		}
	}
	return out
}

// queryDoH sends RFC 8484 DNS-over-HTTPS wire-format queries (application/dns-message).
func (p *Prober) queryDoH(ctx context.Context, host, dohURL string, recTypes []string, timeout time.Duration) queryOutcome {
	hc := p.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: timeout}
	}

	var out queryOutcome
	var firstErr error
	for _, rt := range recTypes {
		qtype, ok := parseQType(rt)
		if !ok {
			continue
		}
		msg := new(mdns.Msg)
		msg.SetQuestion(mdns.Fqdn(host), qtype)
		msg.RecursionDesired = true

		wire, err := msg.Pack()
		if err != nil {
			if firstErr == nil {
				firstErr = err
				out.errCode = model.ErrDNSFailed
			}
			continue
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wire))
		if err != nil {
			if firstErr == nil {
				firstErr = err
				out.errCode = model.ErrDNSFailed
			}
			continue
		}
		httpReq.Header.Set("Content-Type", "application/dns-message")
		httpReq.Header.Set("Accept", "application/dns-message")

		httpResp, err := hc.Do(httpReq)
		if err != nil {
			if firstErr == nil {
				firstErr = err
				out.errCode = probe.ClassifyDNSError(err)
			}
			continue
		}

		body, readErr := io.ReadAll(io.LimitReader(httpResp.Body, 64*1024))
		_ = httpResp.Body.Close()
		if readErr != nil || httpResp.StatusCode != http.StatusOK {
			if firstErr == nil {
				if readErr != nil {
					firstErr = readErr
				} else {
					firstErr = fmt.Errorf("doh status %d", httpResp.StatusCode)
				}
				out.errCode = model.ErrDNSFailed
			}
			continue
		}

		respMsg := new(mdns.Msg)
		if err := respMsg.Unpack(body); err != nil {
			if firstErr == nil {
				firstErr = err
				out.errCode = model.ErrDNSFailed
			}
			continue
		}

		rcodeStr := mdns.RcodeToString[respMsg.Rcode]
		if out.rcode == "" || respMsg.Rcode == mdns.RcodeSuccess {
			out.rcode = rcodeStr
		}
		collectAnswers(respMsg.Answer, &out)
	}

	if len(out.ips) == 0 && firstErr != nil {
		out.err = firstErr
	}
	return out
}

func collectAnswers(answers []mdns.RR, out *queryOutcome) {
	for _, rr := range answers {
		switch v := rr.(type) {
		case *mdns.A:
			ipStr := v.A.String()
			out.records = append(out.records, model.DNSRecord{Type: "A", Value: ipStr, TTL: v.Hdr.Ttl})
			if !slices.Contains(out.ips, ipStr) {
				out.ips = append(out.ips, ipStr)
			}
		case *mdns.AAAA:
			ipStr := v.AAAA.String()
			out.records = append(out.records, model.DNSRecord{Type: "AAAA", Value: ipStr, TTL: v.Hdr.Ttl})
			if !slices.Contains(out.ips, ipStr) {
				out.ips = append(out.ips, ipStr)
			}
		case *mdns.CNAME:
			target := strings.TrimSuffix(v.Target, ".")
			out.records = append(out.records, model.DNSRecord{Type: "CNAME", Value: target, TTL: v.Hdr.Ttl})
			if !slices.Contains(out.cnames, target) {
				out.cnames = append(out.cnames, target)
			}
		}
	}
}

func parseQType(rt string) (uint16, bool) {
	switch strings.ToUpper(strings.TrimSpace(rt)) {
	case "A":
		return mdns.TypeA, true
	case "AAAA":
		return mdns.TypeAAAA, true
	case "CNAME":
		return mdns.TypeCNAME, true
	default:
		return 0, false
	}
}

func evaluateDivergence(d *model.DNSDetails) {
	// Case 1: Local DNS failed or returned NXDOMAIN/empty while control resolver returned valid IPs.
	if len(d.LocalIPs) == 0 && len(d.ControlIPs) > 0 {
		d.Diverged = true
		d.DivergenceReason = fmt.Sprintf("local resolver returned no IPs (rcode=%s, err=%s) while control resolver returned %v", d.LocalRCode, d.LocalError, d.ControlIPs)
		return
	}

	// Case 2: Local DNS returned a sinkhole/private/unspecified IP not present in control resolver answers.
	if len(d.LocalIPs) > 0 && len(d.ControlIPs) > 0 && !isLocalhostName(d.QueryHost) {
		for _, lip := range d.LocalIPs {
			if isSinkholeIP(lip) && !slices.Contains(d.ControlIPs, lip) {
				d.HasSinkholeIP = true
				d.Diverged = true
				d.DivergenceReason = fmt.Sprintf("local resolver returned sinkhole/private IP %s while control resolver returned %v", lip, d.ControlIPs)
				return
			}
		}
	}
}

func isLocalhostName(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// isSinkholeIP checks for unspecified, loopback, RFC1918 private, or CGNAT (100.64.0.0/10) IPs
// commonly used by ISP block pages and DNS sinkholes.
func isSinkholeIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10 (RFC 6598 CGNAT)
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return false
}
