package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/ChengJiuSu/vantaprobe/internal/agent"
	"github.com/ChengJiuSu/vantaprobe/internal/geoip"
	"github.com/ChengJiuSu/vantaprobe/internal/protocol"
	"github.com/ChengJiuSu/vantaprobe/pkg/probe/builtin"
)

func newAgentCmd() *cobra.Command {
	var (
		serverURL   string
		token       string
		agentID     string
		agentName   string
		region      string
		country     string
		asn         uint
		isp         string
		tagsRaw     string
		concurrency int
		geoipASN    string
		geoipCity   string
	)

	cmd := &cobra.Command{
		Use:   "agent",
		Short: "Run a distributed VantaProbe PoP agent (outbound WebSocket connection, NAT-friendly)",
		Example: `  vantaprobe agent --server http://127.0.0.1:8080 --token secret --id ru-mow-1 --tags region=ru,country=RU,asn=12389,isp=rostelecom`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(serverURL) == "" {
				return fmt.Errorf("--server is required")
			}

			tags := parseKeyValueTags(tagsRaw)
			if region == "" {
				region = strings.ToUpper(tags["region"])
			}
			if country == "" {
				country = strings.ToUpper(tags["country"])
			}
			if asn == 0 && tags["asn"] != "" {
				if v, err := strconv.ParseUint(tags["asn"], 10, 64); err == nil {
					asn = uint(v)
				}
			}
			if isp == "" {
				isp = tags["isp"]
			}
			if agentID == "" {
				host, _ := os.Hostname()
				if host == "" {
					host = "agent"
				}
				agentID = fmt.Sprintf("%s-%d", host, time.Now().Unix()%10000)
			}
			if agentName == "" {
				agentName = agentID
			}

			geoReader, err := geoip.Open(geoipASN, geoipCity)
			if err != nil {
				return err
			}
			defer geoReader.Close()

			logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
			a := agent.New(agent.Config{
				ServerURL:      serverURL,
				Token:          token,
				MaxConcurrency: concurrency,
				Info: protocol.AgentInfo{
					ID:      agentID,
					Name:    agentName,
					Region:  region,
					Country: country,
					ASN:     asn,
					ISP:     isp,
					Tags:    tags,
					Version: appVersion,
				},
			}, builtin.NewRegistryWithGeo(geoReader), logger)

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			err = a.Run(ctx)
			if err != nil && ctx.Err() != nil {
				return nil
			}
			return err
		},
	}

	f := cmd.Flags()
	f.StringVar(&serverURL, "server", "", "Control plane URL (e.g. http://server:8080 or wss://probe.example.com)")
	f.StringVar(&token, "token", "", "Agent authentication Bearer token")
	f.StringVar(&agentID, "id", "", "Unique agent ID (defaults to hostname suffix)")
	f.StringVar(&agentName, "name", "", "Human-readable agent name")
	f.StringVar(&region, "region", "", "Region tag (e.g. RU, SEA, EU)")
	f.StringVar(&country, "country", "", "ISO country code (e.g. RU, SG, DE)")
	f.UintVar(&asn, "asn", 0, "Autonomous System Number (e.g. 12389)")
	f.StringVar(&isp, "isp", "", "ISP / carrier organization name")
	f.StringVar(&tagsRaw, "tags", "", "Comma-separated key=value tags (e.g. region=ru,asn=12389,isp=rostelecom)")
	f.IntVar(&concurrency, "concurrency", 8, "Maximum concurrent probes executed by this agent")
	f.StringVar(&geoipASN, "geoip-asn", "", "Optional path to MaxMind GeoLite2-ASN.mmdb for MTR")
	f.StringVar(&geoipCity, "geoip-city", "", "Optional path to MaxMind GeoLite2-City.mmdb for MTR")

	return cmd
}

func parseKeyValueTags(raw string) map[string]string {
	out := make(map[string]string)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}
