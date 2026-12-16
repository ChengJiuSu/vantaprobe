package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ChengJiuSu/vantaprobe/internal/geoip"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/builtin"
)

func newProbeCmd() *cobra.Command {
	var (
		port            int
		timeout         time.Duration
		forceV4         bool
		forceV6         bool
		resolveIP       string
		jsonOutput      bool
		resolver        string
		controlResolver string
		controlDoH      string
		sni             string
		controlSNI      string
		expectedSPKI    string
		insecure        bool
		httpMethod      string
		checkStall      bool
		udpCount        int
		udpInterval     time.Duration
		udpPayloadHex   string
		udpExpectHex    string
		quicPath        string
		mtrMaxHops      int
		mtrCycles       int
		mtrMode         string
		pmtuMin         int
		pmtuMax         int
		pmtuExpectReply bool
		pmtuLocalOnly   bool
		geoipASN        string
		geoipCity       string
	)

	cmd := &cobra.Command{
		Use:   "probe <dns|tcp|tls|http|udp|quic|mtr|pmtu> <target>",
		Short: "Run a single-layer network probe",
		Example: `  vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query
  vantaprobe probe tcp login.example.com --port 443 --ipv4
  vantaprobe probe tls login.example.com --control-sni example.com
  vantaprobe probe http https://login.example.com/health --check-stall
  vantaprobe probe udp battle.example.com --port 9000 --udp-count 10
  vantaprobe probe quic https://api.example.com/health
  vantaprobe probe mtr login.example.com --geoip-asn GeoLite2-ASN.mmdb
  vantaprobe probe pmtu eu-login.example.com --pmtu-min 1280 --pmtu-max 1500`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			protoName := strings.ToLower(strings.TrimSpace(args[0]))
			target := strings.TrimSpace(args[1])

			geoReader, err := geoip.Open(geoipASN, geoipCity)
			if err != nil {
				return err
			}
			defer geoReader.Close()

			reg := builtin.NewRegistryWithGeo(geoReader)
			prober, ok := reg.Get(protoName)
			if !ok {
				return fmt.Errorf("unsupported protocol %q (available: %s)", protoName, strings.Join(reg.Names(), ", "))
			}

			ipVer := model.IPVersionAuto
			if forceV4 && forceV6 {
				return fmt.Errorf("--ipv4 and --ipv6 cannot both be set")
			}
			if forceV4 {
				ipVer = model.IPVersion4
			} else if forceV6 {
				ipVer = model.IPVersion6
			}

			req := model.ProbeRequest{
				Protocol:  protoName,
				Target:    target,
				Port:      port,
				Timeout:   timeout,
				IPVersion: ipVer,
				ResolveIP: resolveIP,
				DNS: &model.DNSRequestOptions{
					Resolver:        resolver,
					ControlResolver: controlResolver,
					ControlDoHURL:   controlDoH,
				},
				TLS: &model.TLSRequestOptions{
					ServerName:         sni,
					ControlSNI:         controlSNI,
					ExpectedSPKI:       expectedSPKI,
					InsecureSkipVerify: insecure,
				},
				HTTP: &model.HTTPRequestOptions{
					Method:             httpMethod,
					Check16KBStall:     checkStall,
					InsecureSkipVerify: insecure,
				},
				UDP: &model.UDPRequestOptions{
					Count:           udpCount,
					Interval:        udpInterval,
					PayloadHex:      udpPayloadHex,
					ExpectPrefixHex: udpExpectHex,
				},
				QUIC: &model.QUICRequestOptions{
					ServerName:         sni,
					HTTP3Path:          quicPath,
					InsecureSkipVerify: insecure,
				},
				MTR: &model.MTRRequestOptions{
					MaxHops:    mtrMaxHops,
					Cycles:     mtrCycles,
					PreferMode: mtrMode,
				},
				PMTU: &model.PMTURequestOptions{
					MinMTU:          pmtuMin,
					MaxMTU:          pmtuMax,
					ExpectReply:     pmtuExpectReply,
					LocalKernelOnly: pmtuLocalOnly || !pmtuExpectReply,
				},
			}

			res, err := prober.Probe(context.Background(), req)
			if err != nil {
				return err
			}

			if jsonOutput {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}

			printProbeResult(res)
			if !res.Success {
				os.Exit(2)
			}
			return nil
		},
	}

	f := cmd.Flags()
	f.IntVar(&port, "port", 0, "Target port override (defaults to protocol standard)")
	f.DurationVar(&timeout, "timeout", 5*time.Second, "Per-probe timeout")
	f.BoolVar(&forceV4, "ipv4", false, "Force IPv4 only")
	f.BoolVar(&forceV6, "ipv6", false, "Force IPv6 only")
	f.StringVar(&resolveIP, "resolve-ip", "", "Pin connection to a specific IP while preserving Host/SNI")
	f.BoolVar(&jsonOutput, "json", false, "Output structured JSON")
	f.StringVar(&resolver, "resolver", "", "DNS: explicit resolver host:port (default: system)")
	f.StringVar(&controlResolver, "control-resolver", "", "DNS: control resolver host:port for poisoning check")
	f.StringVar(&controlDoH, "control-doh", "", "DNS: control DoH URL (RFC 8484) for poisoning check")
	f.StringVar(&sni, "sni", "", "TLS/QUIC: custom SNI server name")
	f.StringVar(&controlSNI, "control-sni", "", "TLS: neutral control SNI for DPI differential probe")
	f.StringVar(&expectedSPKI, "expected-spki", "", "TLS: expected base64 SHA-256 SPKI pin")
	f.BoolVar(&insecure, "insecure", false, "TLS/HTTP/QUIC: skip certificate verification")
	f.StringVar(&httpMethod, "method", "GET", "HTTP: request method")
	f.BoolVar(&checkStall, "check-stall", false, "HTTP: read up to 64KB to detect ~16KB DPI throttling")
	f.IntVar(&udpCount, "udp-count", 10, "UDP: number of probe packets")
	f.DurationVar(&udpInterval, "udp-interval", 50*time.Millisecond, "UDP: spacing between packets")
	f.StringVar(&udpPayloadHex, "udp-payload-hex", "", "UDP: custom hex-encoded game handshake payload")
	f.StringVar(&udpExpectHex, "udp-expect-hex", "", "UDP: expected hex prefix of UDP reply")
	f.StringVar(&quicPath, "quic-path", "/", "QUIC: HTTP/3 request path")
	f.IntVar(&mtrMaxHops, "mtr-max-hops", 20, "MTR: maximum TTL hops")
	f.IntVar(&mtrCycles, "mtr-cycles", 3, "MTR: probe cycles per hop")
	f.StringVar(&mtrMode, "mtr-mode", "", "MTR: probe mode (icmp or tcp-fallback)")
	f.IntVar(&pmtuMin, "pmtu-min", 1280, "PMTU: minimum MTU search bound")
	f.IntVar(&pmtuMax, "pmtu-max", 1500, "PMTU: maximum MTU search bound")
	f.BoolVar(&pmtuExpectReply, "pmtu-expect-reply", true, "PMTU: wait for UDP echo reply at each size (default true)")
	f.BoolVar(&pmtuLocalOnly, "pmtu-local-only", false, "PMTU: only check local kernel EMSGSIZE without waiting for remote echo (degraded)")
	f.StringVar(&geoipASN, "geoip-asn", "", "Optional path to MaxMind GeoLite2-ASN.mmdb")
	f.StringVar(&geoipCity, "geoip-city", "", "Optional path to MaxMind GeoLite2-City.mmdb")

	return cmd
}

func printProbeResult(res *model.ProbeResult) {
	status := "OK"
	if !res.Success {
		status = fmt.Sprintf("FAIL (%s)", res.ErrorCode)
	}
	fmt.Printf("[%s] %s -> %s | %.2fms", strings.ToUpper(res.Protocol), res.Target, status, res.DurationMS)
	if res.ResolvedIP != "" {
		fmt.Printf(" | IP=%s (IPv%s)", res.ResolvedIP, res.IPVersion)
	}
	fmt.Println()
	if res.ErrorMessage != "" {
		fmt.Printf("  Error: %s\n", res.ErrorMessage)
	}
	if res.DNS != nil {
		fmt.Printf("  Local(%s): rcode=%s ips=%v (%.2fms)\n", res.DNS.LocalResolver, res.DNS.LocalRCode, res.DNS.LocalIPs, res.DNS.LocalDurationMS)
		if res.DNS.ControlResolver != "" {
			fmt.Printf("  Control(%s): rcode=%s ips=%v (%.2fms)\n", res.DNS.ControlResolver, res.DNS.ControlRCode, res.DNS.ControlIPs, res.DNS.ControlDurationMS)
		}
		if res.DNS.Diverged || res.DNS.HasSinkholeIP {
			fmt.Printf("  WARNING: DNS divergence/sinkhole detected: %s\n", res.DNS.DivergenceReason)
		}
	}
	if res.TCP != nil {
		fmt.Printf("  TCP: remote=%s connect=%.2fms\n", res.TCP.RemoteAddr, res.TCP.ConnectMS)
	}
	if res.TLS != nil {
		fmt.Printf("  TLS: sni=%s tcp=%.2fms handshake=%.2fms version=%s alpn=%s\n",
			res.TLS.ServerName, res.TLS.TCPConnectMS, res.TLS.HandshakeMS, res.TLS.TLSVersion, res.TLS.ALPN)
		if res.TLS.CertSubject != "" {
			fmt.Printf("  Cert: subject=%q issuer=%q spki=%s verified=%v\n",
				res.TLS.CertSubject, res.TLS.CertIssuer, res.TLS.CertSPKISHA256, res.TLS.CertVerified)
		}
		if res.TLS.ControlSNIResult != nil {
			c := res.TLS.ControlSNIResult
			fmt.Printf("  DPI Control SNI (%s): tcp=%v tls_responded=%v err=%s (%.2fms)\n",
				c.ControlSNI, c.TCPConnected, c.TLSResponded, c.ErrorCode, c.HandshakeMS)
		}
	}
	if res.HTTP != nil {
		fmt.Printf("  HTTP: %s status=%d proto=%s bytes=%d dns=%.1fms tcp=%.1fms tls=%.1fms ttfb=%.1fms total=%.1fms\n",
			res.HTTP.Method, res.HTTP.StatusCode, res.HTTP.Proto, res.HTTP.BytesRead,
			res.HTTP.DNSMS, res.HTTP.TCPMS, res.HTTP.TLSMS, res.HTTP.TTFBMS, res.HTTP.TotalMS)
		if res.HTTP.StalledAtBytes > 0 {
			fmt.Printf("  WARNING: Stream stalled at %d bytes\n", res.HTTP.StalledAtBytes)
		}
		if len(res.HTTP.SafeHeaders) > 0 {
			fmt.Printf("  Headers: %v\n", res.HTTP.SafeHeaders)
		}
	}
	if res.UDP != nil {
		fmt.Printf("  UDP(%s): remote=%s sent=%d recv=%d loss=%.1f%% min=%.1fms avg=%.1fms p95=%.1fms jitter=%.2fms ooo=%d\n",
			res.UDP.Mode, res.UDP.RemoteAddr, res.UDP.Sent, res.UDP.Received, res.UDP.LossPercent,
			res.UDP.MinMS, res.UDP.AvgMS, res.UDP.P95MS, res.UDP.JitterMS, res.UDP.OutOfOrderCount)
	}
	if res.QUIC != nil {
		fmt.Printf("  QUIC/H3: remote=%s sni=%s alpn=%s status=%d handshake=%.1fms ttfb=%.1fms\n",
			res.QUIC.RemoteAddr, res.QUIC.ServerName, res.QUIC.ALPN, res.QUIC.HTTP3StatusCode,
			res.QUIC.HandshakeMS, res.QUIC.TTFBMS)
	}
	if res.PMTU != nil {
		fmt.Printf("  PMTU(%s): discovered=%d bytes (range %d..%d, degraded=%v)\n",
			res.PMTU.Method, res.PMTU.DiscoveredMTU, res.PMTU.MinMTU, res.PMTU.MaxMTU, res.PMTU.CapabilityDegraded)
	}
	if res.MTR != nil {
		fmt.Printf("  MTR(%s, degraded=%v, reached=%v):\n", res.MTR.ProbeMode, res.MTR.CapabilityDegraded, res.MTR.ReachedTarget)
		for _, h := range res.MTR.Hops {
			ip := h.IP
			if ip == "" {
				ip = "*"
			}
			geoTag := ""
			if h.ASN != 0 || h.Country != "" {
				geoTag = fmt.Sprintf(" [AS%d %s %s]", h.ASN, h.ISP, h.Country)
			}
			fmt.Printf("    %2d  %-15s  loss=%5.1f%%  avg=%6.1fms%s\n", h.TTL, ip, h.LossPercent, h.AvgMS, geoTag)
		}
	}
}
