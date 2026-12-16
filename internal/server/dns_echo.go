package server

import (
	"context"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

var safeDNSEchoTokenPattern = regexp.MustCompile(`^[a-z0-9]{8,48}$`)

// DNSEchoObservation records the recursive resolver (LDNS) that queried a unique echo token.
type DNSEchoObservation struct {
	Token      string    `json:"token"`
	ResolverIP string    `json:"resolver_ip"`
	Country    string    `json:"country,omitempty"`
	ASN        uint      `json:"asn,omitempty"`
	ISP        string    `json:"isp,omitempty"`
	QueryType  string    `json:"query_type,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

// dnsEchoStore keeps recent LDNS egress observations in a bounded TTL memory cache
// and optionally runs a lightweight authoritative UDP DNS responder for *.dns_echo_domain.
type dnsEchoStore struct {
	mu       sync.RWMutex
	entries  map[string]DNSEchoObservation
	ttl      time.Duration
	maxItems int

	domain   string
	answerIP net.IP
	geo      probe.GeoLookup
	logger   *slog.Logger

	srvMu     sync.Mutex
	udpServer *dns.Server
}

func newDNSEchoStore(domain, answerIP string, geo probe.GeoLookup, logger *slog.Logger) *dnsEchoStore {
	if geo == nil {
		geo = probe.NoopGeoLookup{}
	}
	if logger == nil {
		logger = slog.Default()
	}
	parsedIP := net.ParseIP(strings.TrimSpace(answerIP))
	if parsedIP == nil {
		parsedIP = net.ParseIP("127.0.0.1")
	}
	return &dnsEchoStore{
		entries:  make(map[string]DNSEchoObservation),
		ttl:      3 * time.Minute,
		maxItems: 4096,
		domain:   strings.ToLower(strings.Trim(strings.TrimSpace(domain), ".")),
		answerIP: parsedIP,
		geo:      geo,
		logger:   logger,
	}
}

// Record stores an observed recursive resolver IP for token.
func (d *dnsEchoStore) Record(token, resolverIP, qtype string) DNSEchoObservation {
	tok := strings.ToLower(strings.TrimSpace(token))
	ipStr := strings.TrimSpace(resolverIP)
	obs := DNSEchoObservation{
		Token:      tok,
		ResolverIP: ipStr,
		QueryType:  qtype,
		ObservedAt: time.Now().UTC(),
	}
	if ip := net.ParseIP(ipStr); ip != nil {
		if info, ok := d.geo.LookupIP(ip); ok {
			obs.Country = info.Country
			obs.ASN = info.ASN
			obs.ISP = info.ISP
		}
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	now := obs.ObservedAt
	if len(d.entries) >= d.maxItems {
		for k, v := range d.entries {
			if now.Sub(v.ObservedAt) > d.ttl {
				delete(d.entries, k)
			}
		}
		if len(d.entries) >= d.maxItems {
			// Evict oldest single item to keep memory bounded.
			var oldestKey string
			var oldestTime time.Time
			for k, v := range d.entries {
				if oldestKey == "" || v.ObservedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.ObservedAt
				}
			}
			if oldestKey != "" {
				delete(d.entries, oldestKey)
			}
		}
	}
	d.entries[tok] = obs
	return obs
}

// Lookup returns a non-expired LDNS observation for token.
func (d *dnsEchoStore) Lookup(token string) (DNSEchoObservation, bool) {
	tok := strings.ToLower(strings.TrimSpace(token))
	if tok == "" {
		return DNSEchoObservation{}, false
	}
	d.mu.RLock()
	obs, ok := d.entries[tok]
	d.mu.RUnlock()
	if !ok {
		return DNSEchoObservation{}, false
	}
	if time.Since(obs.ObservedAt) > d.ttl {
		d.mu.Lock()
		delete(d.entries, tok)
		d.mu.Unlock()
		return DNSEchoObservation{}, false
	}
	return obs, true
}

// ServeDNS implements dns.Handler to answer queries for <token>.<domain> and capture the recursive resolver IP.
func (d *dnsEchoStore) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(r)
	resp.Authoritative = true

	resolverIP := ""
	if addr := w.RemoteAddr(); addr != nil {
		if host, _, err := net.SplitHostPort(addr.String()); err == nil {
			resolverIP = host
		} else {
			resolverIP = addr.String()
		}
	}

	for _, q := range r.Question {
		qname := strings.ToLower(strings.TrimSuffix(q.Name, "."))
		token := d.extractToken(qname)
		if token != "" && resolverIP != "" {
			d.Record(token, resolverIP, dns.TypeToString[q.Qtype])
		}

		switch q.Qtype {
		case dns.TypeA:
			if v4 := d.answerIP.To4(); v4 != nil {
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 5},
					A:   v4,
				})
			}
		case dns.TypeAAAA:
			if d.answerIP.To4() == nil && d.answerIP.To16() != nil {
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 5},
					AAAA: d.answerIP.To16(),
				})
			}
		case dns.TypeTXT:
			resp.Answer = append(resp.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 5},
				Txt: []string{"resolver=" + resolverIP},
			})
		}
	}

	_ = w.WriteMsg(resp)
}

func (d *dnsEchoStore) extractToken(qname string) string {
	if qname == "" {
		return ""
	}
	if d.domain != "" {
		suffix := "." + d.domain
		if !strings.HasSuffix(qname, suffix) {
			return ""
		}
		prefix := strings.TrimSuffix(qname, suffix)
		// Support <token>.<domain>; pick the leftmost label.
		parts := strings.Split(prefix, ".")
		tok := parts[0]
		if safeDNSEchoTokenPattern.MatchString(tok) {
			return tok
		}
		return ""
	}
	parts := strings.Split(qname, ".")
	if len(parts) > 0 && safeDNSEchoTokenPattern.MatchString(parts[0]) {
		return parts[0]
	}
	return ""
}

// StartUDP starts the optional lightweight authoritative UDP DNS Echo server.
func (d *dnsEchoStore) StartUDP(ctx context.Context, listenAddr string) error {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return nil
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	srv := &dns.Server{
		PacketConn: pc,
		Handler:    d,
	}
	d.srvMu.Lock()
	d.udpServer = srv
	d.srvMu.Unlock()

	go func() {
		<-ctx.Done()
		_ = srv.Shutdown()
	}()
	go func() {
		d.logger.Info("dns echo responder started", "component", "dns_echo", "addr", pc.LocalAddr().String(), "domain", d.domain)
		if err := srv.ActivateAndServe(); err != nil && ctx.Err() == nil {
			d.logger.Warn("dns echo responder stopped", "component", "dns_echo", "err", err)
		}
	}()
	return nil
}

// Stop shuts down the DNS Echo UDP listener if running.
func (d *dnsEchoStore) Stop() {
	d.srvMu.Lock()
	srv := d.udpServer
	d.udpServer = nil
	d.srvMu.Unlock()
	if srv != nil {
		_ = srv.Shutdown()
	}
}
