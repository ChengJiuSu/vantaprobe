package mtr_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/mtr"
)

type staticGeo map[string]probe.GeoInfo

func (s staticGeo) LookupIP(ip net.IP) (probe.GeoInfo, bool) {
	if ip == nil {
		return probe.GeoInfo{}, false
	}
	info, ok := s[ip.String()]
	return info, ok
}

func TestMTRProber_GeoASNEnrichmentAndBoundaries(t *testing.T) {
	geo := staticGeo{
		"198.51.100.1": {ASN: 7713, ISP: "PT Telekomunikasi Indonesia", Country: "ID", City: "Jakarta"},
		"198.51.100.2": {ASN: 174, ISP: "Cogent Communications", Country: "US", City: "Los Angeles"},
		"198.51.100.3": {ASN: 13335, ISP: "Cloudflare", Country: "SG", City: "Singapore"},
	}

	p := &mtr.Prober{
		Geo: geo,
		HopRunner: func(_ context.Context, _ net.IP, ttl, _ int, _ time.Duration) (string, time.Duration, bool, error) {
			switch ttl {
			case 1:
				return "198.51.100.1", 10 * time.Millisecond, false, nil
			case 2:
				return "198.51.100.2", 180 * time.Millisecond, false, nil
			default:
				return "198.51.100.3", 210 * time.Millisecond, true, nil
			}
		},
	}

	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "mtr",
		Target:    "198.51.100.3",
		IPVersion: model.IPVersion4,
		Timeout:   3 * time.Second,
		MTR:       &model.MTRRequestOptions{MaxHops: 10, Cycles: 2},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success || !res.MTR.ReachedTarget {
		t.Fatalf("expected reached target, got %+v", res.MTR)
	}
	if len(res.MTR.Hops) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(res.MTR.Hops))
	}
	if res.MTR.Hops[0].ASN != 7713 || res.MTR.Hops[0].ASNChanged {
		t.Fatalf("unexpected hop 1 metadata: %+v", res.MTR.Hops[0])
	}
	if res.MTR.Hops[1].ASN != 174 || !res.MTR.Hops[1].ASNChanged || res.MTR.Hops[1].Country != "US" {
		t.Fatalf("expected ASN change & US detour on hop 2: %+v", res.MTR.Hops[1])
	}
	if res.MTR.Hops[2].ASN != 13335 || !res.MTR.Hops[2].ASNChanged {
		t.Fatalf("expected ASN change on hop 3: %+v", res.MTR.Hops[2])
	}
}

func TestMTRProber_TCPFallbackPrivilegeSafe(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	p := mtr.New(nil)
	res, err := p.Probe(context.Background(), model.ProbeRequest{
		Protocol:  "mtr",
		Target:    "127.0.0.1",
		Port:      port,
		IPVersion: model.IPVersion4,
		Timeout:   2 * time.Second,
		MTR: &model.MTRRequestOptions{
			Cycles:     3,
			PreferMode: "tcp-fallback",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Success || !res.MTR.CapabilityDegraded || res.MTR.ProbeMode != "tcp-fallback" {
		t.Fatalf("expected graceful tcp-fallback success, got %+v", res.MTR)
	}
	if len(res.MTR.Hops) != 1 || res.MTR.Hops[0].Received != 3 {
		t.Fatalf("expected 3/3 received on fallback hop, got %+v", res.MTR.Hops)
	}
}
