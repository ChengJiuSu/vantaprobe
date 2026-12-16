package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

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
	)

	cmd := &cobra.Command{
		Use:   "probe <dns|tcp|tls|http> <target>",
		Short: "Run a single-layer network probe",
		Example: `  vantaprobe probe dns login.example.com --control-doh https://cloudflare-dns.com/dns-query
  vantaprobe probe tcp login.example.com --port 443 --ipv4
  vantaprobe probe tls login.example.com --control-sni example.com
  vantaprobe probe http https://login.example.com/health --check-stall`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			protoName := strings.ToLower(strings.TrimSpace(args[0]))
			target := strings.TrimSpace(args[1])

			reg := builtin.NewRegistry()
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
	f.StringVar(&sni, "sni", "", "TLS: custom SNI server name")
	f.StringVar(&controlSNI, "control-sni", "", "TLS: neutral control SNI for DPI differential probe")
	f.StringVar(&expectedSPKI, "expected-spki", "", "TLS: expected base64 SHA-256 SPKI pin")
	f.BoolVar(&insecure, "insecure", false, "TLS/HTTP: skip certificate verification")
	f.StringVar(&httpMethod, "method", "GET", "HTTP: request method")
	f.BoolVar(&checkStall, "check-stall", false, "HTTP: read up to 64KB to detect ~16KB DPI throttling")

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
}
