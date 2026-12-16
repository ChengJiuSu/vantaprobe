package diagnose_test

import (
	"context"
	"net"
	"testing"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/builtin"
)

func TestRunner_IPv6OnlyTargetExecutesTCPv6WithoutDualStackFlag(t *testing.T) {
	// Reserve and immediately close an IPv6 loopback port so TCPv6 fails deterministically.
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable in this environment: %v", err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	runner := diagnose.NewRunner(builtin.NewRegistry())
	profile := &model.DiagProfile{
		SchemaVersion: model.SchemaVersion,
		Name:          "ipv6-only-test",
		Timeout:       "1s",
		Targets: []model.DiagTarget{
			{
				Name:           "v6-only-tcp",
				Host:           "::1",
				Port:           closedPort,
				CheckDualStack: false, // Explicitly false!
			},
		},
	}

	report, err := runner.RunProfile(context.Background(), profile)
	if err != nil {
		t.Fatalf("RunProfile failed: %v", err)
	}
	if len(report.Results) != 1 {
		t.Fatalf("expected 1 target result")
	}
	r := report.Results[0]
	if r.TCPv6 == nil {
		t.Fatalf("expected IPv6-only target to execute TCPv6 even when CheckDualStack=false")
	}
	if r.TCPv6.Success || r.Healthy {
		t.Fatalf("expected closed IPv6 target to fail, got tcp6=%+v healthy=%v", r.TCPv6, r.Healthy)
	}
}

func TestRunner_InvalidProbeInputIsRecordedNotSwallowed(t *testing.T) {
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

	runner := diagnose.NewRunner(builtin.NewRegistry())
	profile := &model.DiagProfile{
		SchemaVersion: model.SchemaVersion,
		Name:          "invalid-input-test",
		Timeout:       "1s",
		Targets: []model.DiagTarget{
			{
				Name:          "bad-http-and-udp",
				Host:          "127.0.0.1",
				Port:          port,
				URL:           "http://[::1", // Invalid URL causes HTTP prober to return Go error
				CheckUDP:      true,
				UDPPayloadHex: "zzzz-not-hex", // Invalid hex causes UDP prober to return Go error
			},
		},
	}

	report, err := runner.RunProfile(context.Background(), profile)
	if err != nil {
		t.Fatalf("RunProfile failed: %v", err)
	}
	r := report.Results[0]
	if r.HTTP == nil || r.HTTP.Success || r.HTTP.ErrorCode != model.ErrInvalidInput {
		t.Fatalf("expected invalid HTTP input recorded as %s, got %+v", model.ErrInvalidInput, r.HTTP)
	}
	if r.UDP == nil || r.UDP.Success || r.UDP.ErrorCode != model.ErrInvalidInput {
		t.Fatalf("expected invalid UDP hex recorded as %s, got %+v", model.ErrInvalidInput, r.UDP)
	}
	if r.Healthy || report.OverallStatus == "HEALTHY" {
		t.Fatalf("target with invalid probe errors must never be reported HEALTHY, got overall=%s verdicts=%+v",
			report.OverallStatus, r.Verdicts)
	}
	// Verify 128-bit ReportID entropy (VP-YYYYMMDD-<32 hex chars> = 44 chars).
	if len(report.ReportID) != len("VP-20261216-")+32 {
		t.Fatalf("expected 128-bit ReportID (44 chars), got %q (len=%d)", report.ReportID, len(report.ReportID))
	}
}
