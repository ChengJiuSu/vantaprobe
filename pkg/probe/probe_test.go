package probe_test

import (
	"context"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe"
)

type stubProber struct {
	name string
}

func (s stubProber) Name() string { return s.name }
func (s stubProber) Probe(_ context.Context, _ model.ProbeRequest) (*model.ProbeResult, error) {
	return &model.ProbeResult{Protocol: s.name, Success: true}, nil
}

func TestRegistryGet_HTTPSAlias(t *testing.T) {
	reg := probe.NewRegistry()
	reg.Register(stubProber{name: "http"})

	for _, name := range []string{"http", "HTTP", "https", "HTTPS", " https "} {
		p, ok := reg.Get(name)
		if !ok || p == nil || p.Name() != "http" {
			t.Fatalf("Registry.Get(%q) = (%v, %v), want http prober", name, p, ok)
		}
	}
}
