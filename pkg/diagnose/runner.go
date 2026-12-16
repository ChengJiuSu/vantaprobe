package diagnose

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// Runner orchestrates executing a multi-target DiagProfile across layered probers and analyzes verdicts.
type Runner struct {
	Registry    *probe.Registry
	Concurrency int
}

// NewRunner creates a Runner backed by the given prober registry.
func NewRunner(reg *probe.Registry) *Runner {
	return &Runner{
		Registry:    reg,
		Concurrency: 4,
	}
}

// LoadProfile reads and validates a YAML (or JSON) DiagProfile file from disk.
func LoadProfile(path string) (*model.DiagProfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile %q: %w", path, err)
	}
	var p model.DiagProfile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse profile %q: %w", path, err)
	}
	if p.SchemaVersion == "" {
		p.SchemaVersion = model.SchemaVersion
	}
	if p.Name == "" {
		p.Name = "custom-profile"
	}
	if len(p.Targets) == 0 {
		return nil, fmt.Errorf("profile %q defines no targets", path)
	}
	for i := range p.Targets {
		t := &p.Targets[i]
		if t.Host == "" && t.URL != "" {
			if u, uErr := url.Parse(t.URL); uErr == nil {
				t.Host = u.Hostname()
			}
		}
		if t.Host == "" {
			return nil, fmt.Errorf("profile target[%d] missing host and url", i)
		}
		if t.Name == "" {
			t.Name = t.Host
		}
		if t.Port <= 0 {
			if strings.HasPrefix(strings.ToLower(t.URL), "http://") {
				t.Port = 80
			} else {
				t.Port = 443
			}
		}
	}
	return &p, nil
}

// RunProfile executes all targets in profile concurrently and returns a complete DiagReport.
func (r *Runner) RunProfile(ctx context.Context, profile *model.DiagProfile) (*model.DiagReport, error) {
	if profile == nil {
		return nil, fmt.Errorf("profile is nil")
	}
	if r.Registry == nil {
		return nil, fmt.Errorf("prober registry is nil")
	}

	timeout := probe.DefaultTimeout
	if profile.Timeout != "" {
		if d, err := time.ParseDuration(profile.Timeout); err == nil && d > 0 {
			timeout = d
		}
	}

	startedAt := time.Now().UTC()
	clientCtx := collectClientContext(profile)

	conc := r.Concurrency
	if conc <= 0 {
		conc = 4
	}

	results := make([]model.TargetDiagResult, len(profile.Targets))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for i, target := range profile.Targets {
		wg.Add(1)
		go func(idx int, tgt model.DiagTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = r.runTarget(ctx, profile, tgt, timeout)
		}(i, target)
	}
	wg.Wait()

	completedAt := time.Now().UTC()
	overall := computeOverallStatus(results)

	return &model.DiagReport{
		SchemaVersion: model.SchemaVersion,
		ReportID:      generateReportID(startedAt),
		ProfileName:   profile.Name,
		Region:        profile.Region,
		StartedAt:     startedAt,
		CompletedAt:   completedAt,
		DurationMS:    probe.DurationMS(completedAt.Sub(startedAt)),
		Client:        clientCtx,
		Results:       results,
		OverallStatus: overall,
	}, nil
}

func (r *Runner) runTarget(ctx context.Context, profile *model.DiagProfile, tgt model.DiagTarget, timeout time.Duration) model.TargetDiagResult {
	out := model.TargetDiagResult{
		Target: tgt,
	}

	dnsProber, hasDNS := r.Registry.Get("dns")
	tcpProber, hasTCP := r.Registry.Get("tcp")
	tlsProber, hasTLS := r.Registry.Get("tls")
	httpProber, hasHTTP := r.Registry.Get("http")
	udpProber, hasUDP := r.Registry.Get("udp")
	quicProber, hasQUIC := r.Registry.Get("quic")
	mtrProber, hasMTR := r.Registry.Get("mtr")
	pmtuProber, hasPMTU := r.Registry.Get("pmtu")

	resolvedV4 := ""
	resolvedV6 := ""
	if tgt.ResolveIP != "" {
		if probe.DetectIPVersion(tgt.ResolveIP) == model.IPVersion6 {
			resolvedV6 = tgt.ResolveIP
		} else {
			resolvedV4 = tgt.ResolveIP
		}
	} else if ip := net.ParseIP(tgt.Host); ip != nil {
		if ip.To4() != nil {
			resolvedV4 = ip.String()
		} else {
			resolvedV6 = ip.String()
		}
	}

	// Step 1: DNS probe (skip only if target host is already an IP literal and no ResolveIP override).
	if hasDNS && net.ParseIP(tgt.Host) == nil {
		dnsOpts := &model.DNSRequestOptions{
			RecordTypes: []string{"A", "AAAA"},
		}
		if profile.DNS != nil {
			dnsOpts.Resolver = profile.DNS.LocalResolver
			dnsOpts.ControlResolver = profile.DNS.ControlResolver
			dnsOpts.ControlDoHURL = profile.DNS.ControlDoHURL
		}
		res, err := dnsProber.Probe(ctx, model.ProbeRequest{
			Protocol: "dns",
			Target:   tgt.Host,
			Timeout:  timeout,
			DNS:      dnsOpts,
		})
		if err == nil && res != nil {
			out.DNS = res
			if res.DNS != nil && resolvedV4 == "" && resolvedV6 == "" {
				for _, ipStr := range res.DNS.LocalIPs {
					if probe.DetectIPVersion(ipStr) == model.IPVersion4 && resolvedV4 == "" {
						resolvedV4 = ipStr
					} else if probe.DetectIPVersion(ipStr) == model.IPVersion6 && resolvedV6 == "" {
						resolvedV6 = ipStr
					}
				}
			}
		}
	}

	// Step 2: Explicit L4 TCP probes (IPv4 and optional IPv6 dual-stack).
	if hasTCP {
		if resolvedV4 != "" || (resolvedV6 == "" && (out.DNS == nil || out.DNS.Success)) {
			res, err := tcpProber.Probe(ctx, model.ProbeRequest{
				Protocol:  "tcp",
				Target:    tgt.Host,
				Port:      tgt.Port,
				Timeout:   timeout,
				IPVersion: model.IPVersion4,
				ResolveIP: resolvedV4,
			})
			if err == nil && res != nil {
				out.TCPv4 = res
				if resolvedV4 == "" && res.ResolvedIP != "" {
					resolvedV4 = res.ResolvedIP
				}
			}
		}
		if tgt.CheckDualStack && resolvedV6 != "" {
			res, err := tcpProber.Probe(ctx, model.ProbeRequest{
				Protocol:  "tcp",
				Target:    tgt.Host,
				Port:      tgt.Port,
				Timeout:   timeout,
				IPVersion: model.IPVersion6,
				ResolveIP: resolvedV6,
			})
			if err == nil && res != nil {
				out.TCPv6 = res
			}
		}
	}

	// Pick best resolved IP for upper layers (prefer IPv4 when available).
	activeIP := resolvedV4
	if activeIP == "" {
		activeIP = resolvedV6
	}

	// Step 3: L4.5 TLS + SNI/DPI Differential probe.
	wantTLS := tgt.Port == 443 || strings.HasPrefix(strings.ToLower(tgt.URL), "https://") || tgt.ControlSNI != "" || tgt.ExpectedSPKI != ""
	if hasTLS && wantTLS && (out.DNS == nil || out.DNS.Success || activeIP != "") {
		res, err := tlsProber.Probe(ctx, model.ProbeRequest{
			Protocol:  "tls",
			Target:    tgt.Host,
			Port:      tgt.Port,
			Timeout:   timeout,
			ResolveIP: activeIP,
			TLS: &model.TLSRequestOptions{
				ServerName:         tgt.Host,
				ControlSNI:         tgt.ControlSNI,
				ExpectedSPKI:       tgt.ExpectedSPKI,
				InsecureSkipVerify: tgt.InsecureSkipVerify,
			},
		})
		if err == nil && res != nil {
			out.TLS = res
		}
	}

	// Step 4: L7 HTTP/HTTPS probe (including optional 16KB stall check).
	if hasHTTP && tgt.URL != "" && (out.DNS == nil || out.DNS.Success || activeIP != "") {
		res, err := httpProber.Probe(ctx, model.ProbeRequest{
			Protocol:  "http",
			Target:    tgt.URL,
			Timeout:   timeout,
			ResolveIP: activeIP,
			HTTP: &model.HTTPRequestOptions{
				ExpectedStatuses:   tgt.ExpectedStatuses,
				Check16KBStall:     tgt.Check16KBStall,
				InsecureSkipVerify: tgt.InsecureSkipVerify,
			},
		})
		if err == nil && res != nil {
			out.HTTP = res
		}
	}

	// Step 5: Optional L4 UDP game-gateway burst probe.
	if hasUDP && tgt.CheckUDP && (out.DNS == nil || out.DNS.Success || activeIP != "") {
		udpPort := tgt.UDPPort
		if udpPort <= 0 {
			udpPort = tgt.Port
		}
		res, err := udpProber.Probe(ctx, model.ProbeRequest{
			Protocol:  "udp",
			Target:    tgt.Host,
			Port:      udpPort,
			Timeout:   timeout,
			ResolveIP: activeIP,
			UDP: &model.UDPRequestOptions{
				PayloadHex:      tgt.UDPPayloadHex,
				ExpectPrefixHex: tgt.UDPExpectPrefixHex,
			},
		})
		if err == nil && res != nil {
			out.UDP = res
		}
	}

	// Step 6: Optional QUIC / HTTP3 probe.
	if hasQUIC && tgt.CheckQUIC && (out.DNS == nil || out.DNS.Success || activeIP != "") {
		qPort := tgt.QUICPort
		if qPort <= 0 {
			qPort = tgt.Port
		}
		res, err := quicProber.Probe(ctx, model.ProbeRequest{
			Protocol:  "quic",
			Target:    tgt.Host,
			Port:      qPort,
			Timeout:   timeout,
			ResolveIP: activeIP,
			QUIC: &model.QUICRequestOptions{
				ServerName:         tgt.Host,
				InsecureSkipVerify: tgt.InsecureSkipVerify,
			},
		})
		if err == nil && res != nil {
			out.QUIC = res
		}
	}

	// Step 7: Optional Path MTU binary-search probe.
	if hasPMTU && tgt.CheckPMTU && (out.DNS == nil || out.DNS.Success || activeIP != "") {
		pmtuPort := tgt.PMTUPort
		if pmtuPort <= 0 {
			pmtuPort = 33434
		}
		res, err := pmtuProber.Probe(ctx, model.ProbeRequest{
			Protocol:  "pmtu",
			Target:    tgt.Host,
			Port:      pmtuPort,
			Timeout:   timeout,
			ResolveIP: activeIP,
			PMTU: &model.PMTURequestOptions{
				ExpectReply: tgt.PMTUExpectReply,
			},
		})
		if err == nil && res != nil {
			out.PMTU = res
		}
	}

	// Step 8: Optional MTR hop-by-hop trace with GeoIP/ASN enrichment.
	if hasMTR && tgt.CheckMTR && (out.DNS == nil || out.DNS.Success || activeIP != "") {
		res, err := mtrProber.Probe(ctx, model.ProbeRequest{
			Protocol:  "mtr",
			Target:    tgt.Host,
			Port:      tgt.Port,
			Timeout:   timeout,
			ResolveIP: activeIP,
		})
		if err == nil && res != nil {
			out.MTR = res
		}
	}

	out.Verdicts, out.Healthy = Analyze(&out)
	return out
}

func collectClientContext(profile *model.DiagProfile) model.ClientContext {
	ctx := model.ClientContext{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
	if profile != nil && profile.DNS != nil && profile.DNS.LocalResolver != "" {
		ctx.LocalResolver = profile.DNS.LocalResolver
	} else {
		ctx.LocalResolver = "system"
	}

	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			if ipNet.IP.To4() != nil {
				ctx.HasIPv4 = true
			} else {
				ctx.HasIPv6 = true
			}
		}
	}
	return ctx
}

func computeOverallStatus(results []model.TargetDiagResult) string {
	hasCritical := false
	hasWarning := false
	for _, r := range results {
		for _, v := range r.Verdicts {
			switch v.Severity {
			case model.SeverityCritical:
				hasCritical = true
			case model.SeverityWarning:
				hasWarning = true
			}
		}
	}
	if hasCritical {
		return "CRITICAL"
	}
	if hasWarning {
		return "DEGRADED"
	}
	return "HEALTHY"
}

func generateReportID(ts time.Time) string {
	buf := make([]byte, 2)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("VP-%s-%s", ts.UTC().Format("20060102"), strings.ToUpper(hex.EncodeToString(buf)))
}
