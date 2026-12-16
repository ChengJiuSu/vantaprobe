package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/ChengJiuSu/vantaprobe/pkg/diagnose"
	"github.com/ChengJiuSu/vantaprobe/pkg/model"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/builtin"
)

// Example demonstrating how a game launcher helper or backend Go tool embeds
// VantaProbe's library packages directly with zero internal/ coupling.
func main() {
	profile := &model.DiagProfile{
		SchemaVersion: model.SchemaVersion,
		Name:          "launcher-self-check",
		Region:        "RU",
		Timeout:       "5s",
		DNS: &model.ProfileDNS{
			ControlDoHURL: "https://cloudflare-dns.com/dns-query",
		},
		Targets: []model.DiagTarget{
			{
				Name:           "game-login",
				Host:           "example.com",
				Port:           443,
				URL:            "https://example.com/",
				ControlSNI:     "example.org",
				CheckDualStack: true,
				Check16KBStall: true,
			},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runner := diagnose.NewRunner(builtin.NewRegistry())
	report, err := runner.RunProfile(ctx, profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "diagnostic failed: %v\n", err)
		os.Exit(1)
	}

	// Localize verdicts for player-facing UI ("en", "zh", or "ru").
	diagnose.LocalizeReport(report, "zh")

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
}
