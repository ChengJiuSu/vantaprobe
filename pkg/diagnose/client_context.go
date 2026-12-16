package diagnose

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

// ClientContextOptions configures optional active client-context enrichment (echo/LDNS/source/ticket/mobile platform env).
type ClientContextOptions struct {
	Source         string // defaults to "cli"
	TicketID       string
	EchoURL        string // e.g. "https://diag.example.com/api/v1/echo"
	IPv4EchoURL    string
	IPv6EchoURL    string
	DNSEchoDomain  string
	PlatformNetEnv *model.ClientNetEnv // Optional native OS env injected by Android/iOS bridge
	HTTPClient     *http.Client
}

type echoPayload struct {
	ClientIP     string `json:"client_ip"`
	IPVersion    string `json:"ip_version"`
	Country      string `json:"country"`
	ASN          uint   `json:"asn"`
	ISP          string `json:"isp"`
	ServerTimeMS int64  `json:"server_time_ms"`
}

type dnsEchoPayload struct {
	ResolverIP string `json:"resolver_ip"`
	Country    string `json:"country"`
	ASN        uint   `json:"asn"`
	ISP        string `json:"isp"`
}

type clientEchoMeta struct {
	Country string
	ASN     uint
}

var vpnInterfacePrefixes = []string{
	"tun", "tap", "utun", "wg", "tailscale", "ppp", "warp",
	"clash", "mihomo", "singbox", "wireguard", "zerotier", "nordlynx",
}

func collectEnrichedClientContext(ctx context.Context, profile *model.DiagProfile, opts ClientContextOptions) (model.ClientContext, clientEchoMeta) {
	c := collectClientContext(profile)
	if strings.TrimSpace(opts.Source) != "" {
		c.Source = strings.TrimSpace(opts.Source)
	} else {
		c.Source = "cli"
	}
	c.TicketID = strings.TrimSpace(opts.TicketID)
	c.Timezone = time.Now().Location().String()

	if resolvers := discoverSystemResolvers("/etc/resolv.conf"); len(resolvers) > 0 {
		c.LocalResolvers = resolvers
		if c.LocalResolver == "" || c.LocalResolver == "system" {
			c.LocalResolver = resolvers[0]
		}
	}

	proxyHints := detectProxyEnv()
	if len(proxyHints) > 0 {
		c.ProxyDetected = true
		c.ProxyHints = append(c.ProxyHints, proxyHints...)
	}

	vpnHints := detectVPNInterfaces()
	if len(vpnHints) > 0 {
		c.VPNDetected = true
		c.ProxyHints = append(c.ProxyHints, vpnHints...)
	}

	var meta clientEchoMeta
	httpCli := opts.HTTPClient
	if httpCli == nil {
		httpCli = &http.Client{Timeout: 4 * time.Second}
	}

	if echoURL := normalizeEchoEndpoint(opts.EchoURL); echoURL != "" {
		if ep, offsetMS, ok := fetchEchoEndpoint(ctx, httpCli, echoURL); ok {
			c.PreferredIPVersion = ep.IPVersion
			c.ClockOffsetMS = offsetMS
			meta.Country = strings.ToUpper(strings.TrimSpace(ep.Country))
			meta.ASN = ep.ASN
			switch ep.IPVersion {
			case "ipv4":
				c.PublicIPv4 = ep.ClientIP
				c.HasIPv4 = true
			case "ipv6":
				c.PublicIPv6 = ep.ClientIP
				c.HasIPv6 = true
			}
		}
	}

	if v4URL := normalizeEchoEndpoint(opts.IPv4EchoURL); v4URL != "" {
		if ep, _, ok := fetchEchoEndpoint(ctx, httpCli, v4URL); ok && ep.ClientIP != "" {
			c.PublicIPv4 = ep.ClientIP
			c.HasIPv4 = true
		}
	}
	if v6URL := normalizeEchoEndpoint(opts.IPv6EchoURL); v6URL != "" {
		if ep, _, ok := fetchEchoEndpoint(ctx, httpCli, v6URL); ok && ep.ClientIP != "" {
			c.PublicIPv6 = ep.ClientIP
			c.HasIPv6 = true
		}
	}

	if opts.DNSEchoDomain != "" && opts.EchoURL != "" {
		if obs, ok := probeNativeDNSEcho(ctx, httpCli, opts.EchoURL, opts.DNSEchoDomain); ok {
			c.LDNSEgressIP = obs.ResolverIP
			c.LDNSCountry = strings.ToUpper(strings.TrimSpace(obs.Country))
			c.LDNSASN = obs.ASN
			c.LDNSISP = obs.ISP
		}
	}

	return c, meta
}

// AnalyzeClientContext evaluates client-wide environment anomalies (clock skew, LDNS egress mismatch, active proxy/VPN).
func AnalyzeClientContext(c model.ClientContext, clientCountry string, clientASN uint) []model.Verdict {
	return AnalyzeClientContextWithEnv(c, nil, clientCountry, clientASN)
}

// AnalyzeClientContextWithEnv evaluates both client context and comprehensive net_env findings (including hosts overrides).
func AnalyzeClientContextWithEnv(c model.ClientContext, env *model.ClientNetEnv, clientCountry string, clientASN uint) []model.Verdict {
	var verdicts []model.Verdict

	if env != nil && len(env.HostsMatches) > 0 {
		var ev []string
		for _, m := range env.HostsMatches {
			ev = append(ev, fmt.Sprintf("hosts_override=%s->%s", m.Host, m.MappedIP))
		}
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictHostsHijack,
			Severity:   model.SeverityWarning,
			Confidence: 0.98,
			Summary:    fmt.Sprintf("Static hosts-file override detected for %d diagnostic target(s); DNS resolution is bypassed", len(env.HostsMatches)),
			Evidence:   ev,
			Recommendations: []string{
				"Inspect OS hosts file (/etc/hosts or C:\\Windows\\System32\\drivers\\etc\\hosts) and remove stale entries for game/service domains",
			},
		})
	}

	if math.Abs(float64(c.ClockOffsetMS)) > 60000 {
		sec := c.ClockOffsetMS / 1000
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictClockSkewTLSRisk,
			Severity:   model.SeverityWarning,
			Confidence: 0.95,
			Summary:    fmt.Sprintf("Client system clock differs from server time by %ds (TLS certificate validation risk)", sec),
			Evidence:   []string{fmt.Sprintf("clock_offset_ms=%d", c.ClockOffsetMS)},
			Recommendations: []string{
				"Enable automatic OS date/time synchronization (NTP) to prevent TLS certificate validation errors",
			},
		})
	}

	cc := strings.ToUpper(strings.TrimSpace(clientCountry))
	lc := strings.ToUpper(strings.TrimSpace(c.LDNSCountry))
	if c.LDNSEgressIP != "" && ((cc != "" && lc != "" && cc != lc) || (clientASN > 0 && c.LDNSASN > 0 && clientASN != c.LDNSASN)) {
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictLDNSEgressMismatch,
			Severity:   model.SeverityWarning,
			Confidence: 0.85,
			Summary:    fmt.Sprintf("Local DNS egress (%s AS%d) differs from client public network (%s AS%d)", lc, c.LDNSASN, cc, clientASN),
			Evidence: []string{
				fmt.Sprintf("ldns_egress_ip=%s", c.LDNSEgressIP),
				fmt.Sprintf("ldns=%s/AS%d client=%s/AS%d", lc, c.LDNSASN, cc, clientASN),
			},
			Recommendations: []string{
				"Switch DNS to ISP default or an ECS-capable local resolver so CDN Geo-DNS routes to a nearby edge",
			},
		})
	}

	if c.ProxyDetected || c.VPNDetected {
		kind := "proxy"
		if c.ProxyDetected && c.VPNDetected {
			kind = "proxy and VPN tunnel"
		} else if c.VPNDetected {
			kind = "VPN/tunnel interface"
		}
		verdicts = append(verdicts, model.Verdict{
			Code:       model.VerdictLocalProxyOrVPN,
			Severity:   model.SeverityInfo,
			Confidence: 0.80,
			Summary:    fmt.Sprintf("Local %s detected on client host; traffic routing may bypass normal ISP path", kind),
			Evidence:   append([]string(nil), c.ProxyHints...),
			Recommendations: []string{
				"Retest with VPN/proxy temporarily disabled if experiencing unexpected geo-blocking or high latency",
			},
		})
	}

	return verdicts
}

func discoverSystemResolvers(resolvConfPath string) []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(resolvConfPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []string
	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			ip := strings.TrimSpace(fields[1])
			if net.ParseIP(ip) != nil && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

func detectProxyEnv() []string {
	keys := []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
	seen := make(map[string]bool)
	var hints []string
	for _, k := range keys {
		val := strings.TrimSpace(os.Getenv(k))
		if val == "" {
			continue
		}
		lk := strings.ToUpper(k)
		if seen[lk] {
			continue
		}
		seen[lk] = true
		hints = append(hints, fmt.Sprintf("env:%s=%s", lk, probe.SanitizeURL(val)))
	}
	return hints
}

func detectVPNInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var hints []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(iface.Name))
		for _, pref := range vpnInterfacePrefixes {
			if strings.HasPrefix(name, pref) {
				// On macOS, idle utun interfaces without unicast addresses are common; check for an assigned IP.
				addrs, aErr := iface.Addrs()
				if aErr == nil && len(addrs) > 0 {
					hints = append(hints, "iface:"+iface.Name)
				}
				break
			}
		}
	}
	return hints
}

func normalizeEchoEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.TrimRight(s, "/")
	if strings.HasSuffix(s, "/api/v1/echo") {
		return s
	}
	s = strings.TrimSuffix(s, "/api/v1/reports")
	return s + "/api/v1/echo"
}

func fetchEchoEndpoint(ctx context.Context, client *http.Client, endpoint string) (echoPayload, int64, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	t0 := time.Now().UTC()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return echoPayload{}, 0, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return echoPayload{}, 0, false
	}
	defer resp.Body.Close()
	t1 := time.Now().UTC()

	if resp.StatusCode != http.StatusOK {
		return echoPayload{}, 0, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return echoPayload{}, 0, false
	}
	var ep echoPayload
	if err := json.Unmarshal(body, &ep); err != nil {
		return echoPayload{}, 0, false
	}
	var offsetMS int64
	if ep.ServerTimeMS > 0 {
		midMS := (t0.UnixMilli() + t1.UnixMilli()) / 2
		offsetMS = midMS - ep.ServerTimeMS
	}
	return ep, offsetMS, true
}

func probeNativeDNSEcho(ctx context.Context, client *http.Client, echoBaseURL, domain string) (dnsEchoPayload, bool) {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	tok := hex.EncodeToString(buf)

	fqdn := tok + "." + strings.Trim(strings.TrimSpace(domain), ".")
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, _ = net.DefaultResolver.LookupHost(lookupCtx, fqdn)
	cancel()

	base := strings.TrimRight(strings.TrimSpace(echoBaseURL), "/")
	base = strings.TrimSuffix(base, "/api/v1/echo")
	base = strings.TrimSuffix(base, "/api/v1/reports")
	endpoint := base + "/api/v1/dns-echo/" + tok

	reqCtx, cancel2 := context.WithTimeout(ctx, 3*time.Second)
	defer cancel2()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return dnsEchoPayload{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return dnsEchoPayload{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return dnsEchoPayload{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return dnsEchoPayload{}, false
	}
	var obs dnsEchoPayload
	if err := json.Unmarshal(body, &obs); err != nil || obs.ResolverIP == "" {
		return dnsEchoPayload{}, false
	}
	return obs, true
}
