package dns_test

import (
	"context"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/dns"
	"github.com/ChengJiuSu/vantaprobe/test/sim"
)

func TestDNSProber_PoisoningSinkholeDetected(t *testing.T) {
	ispDNS := sim.StartMockDNSServer(t, map[string][]string{
		"login.game.test": {"10.10.10.10"}, // ISP sinkhole IP
	}, nil)
	dohSrv := sim.StartMockDoHServer(t, map[string][]string{
		"login.game.test": {"203.0.113.10"}, // Authentic public IP via DoH
	}, nil)

	p := dns.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "dns",
		Target:   "login.game.test",
		Timeout:  2 * time.Second,
		DNS: &model.DNSRequestOptions{
			Resolver:      ispDNS,
			ControlDoHURL: dohSrv.URL,
			RecordTypes:   []string{"A"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.DNS == nil {
		t.Fatalf("expected DNS details")
	}
	if !res.DNS.HasSinkholeIP || !res.DNS.Diverged {
		t.Fatalf("expected sinkhole + divergence, got %+v", res.DNS)
	}
}

func TestDNSProber_NXDomainPoisoningDetected(t *testing.T) {
	ispDNS := sim.StartMockDNSServer(t, nil, map[string]int{
		"login.game.test": mdns.RcodeNameError, // ISP spoofed NXDOMAIN
	})
	ctrlDNS := sim.StartMockDNSServer(t, map[string][]string{
		"login.game.test": {"203.0.113.10"},
	}, nil)

	p := dns.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "dns",
		Target:   "login.game.test",
		Timeout:  2 * time.Second,
		DNS: &model.DNSRequestOptions{
			Resolver:        ispDNS,
			ControlResolver: ctrlDNS,
			RecordTypes:     []string{"A"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Success {
		t.Fatalf("expected local lookup failure")
	}
	if res.ErrorCode != model.ErrDNSNXDomain {
		t.Fatalf("expected %s, got %s", model.ErrDNSNXDomain, res.ErrorCode)
	}
	if !res.DNS.Diverged {
		t.Fatalf("expected divergence between local NXDOMAIN and control answer, got %+v", res.DNS)
	}
}

func TestDNSProber_HealthyGeoDNSNoFalsePositive(t *testing.T) {
	// Different valid public IPs (normal CDN GeoDNS behavior) must NOT trigger sinkhole poisoning.
	ispDNS := sim.StartMockDNSServer(t, map[string][]string{
		"cdn.game.test": {"198.51.100.1"},
	}, nil)
	ctrlDNS := sim.StartMockDNSServer(t, map[string][]string{
		"cdn.game.test": {"203.0.113.2"},
	}, nil)

	p := dns.New()
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol: "dns",
		Target:   "cdn.game.test",
		Timeout:  2 * time.Second,
		DNS: &model.DNSRequestOptions{
			Resolver:        ispDNS,
			ControlResolver: ctrlDNS,
			RecordTypes:     []string{"A"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success {
		t.Fatalf("expected healthy DNS resolution, got %s: %s", res.ErrorCode, res.ErrorMessage)
	}
	if res.DNS.Diverged || res.DNS.HasSinkholeIP {
		t.Fatalf("expected no poisoning false positive on distinct public GeoDNS IPs, got %+v", res.DNS)
	}
}
