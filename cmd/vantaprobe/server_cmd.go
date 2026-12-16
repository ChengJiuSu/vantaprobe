package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/ChengJiuSu/vantaprobe/internal/config"
	"github.com/ChengJiuSu/vantaprobe/internal/geoip"
	"github.com/ChengJiuSu/vantaprobe/internal/server"
	"github.com/ChengJiuSu/vantaprobe/internal/storage"
)

func newServerCmd() *cobra.Command {
	var (
		configPath    string
		listenAddr    string
		storageDriver string
		storageDSN    string
		clickhouseURL string
		agentToken    string
		adminToken    string
	)

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run the VantaProbe control plane (API, WebSocket Agent Hub, baseline diff, alerts, /metrics)",
		Example: `  vantaprobe server
  vantaprobe server --config configs/server.example.yaml
  vantaprobe server --listen :8080 --dsn vantaprobe.db --agent-token secret`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.LoadServerConfig(configPath)
			if err != nil {
				return err
			}
			if listenAddr != "" {
				cfg.ListenAddr = listenAddr
			}
			if storageDriver != "" {
				cfg.StorageDriver = storageDriver
			}
			if storageDSN != "" {
				cfg.StorageDSN = storageDSN
			}
			if clickhouseURL != "" {
				cfg.ClickHouseURL = clickhouseURL
			}
			if agentToken != "" {
				cfg.AgentToken = agentToken
			}
			if adminToken != "" {
				cfg.AdminToken = adminToken
			}

			logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

			store, err := storage.Open(cfg.StorageDriver, cfg.StorageDSN, cfg.ClickHouseURL)
			if err != nil {
				return err
			}
			defer store.Close()

			geoReader, err := geoip.Open(cfg.GeoIPASNPath, cfg.GeoIPCityPath)
			if err != nil {
				return err
			}
			defer geoReader.Close()

			var geoLookup server.GeoLookupInterface = geoReader
			if cfg.GeoIPFallbackAPI {
				geoLookup = geoip.NewCachedFallbackLookup(geoReader, cfg.GeoIPFallbackURL)
			}

			srv := server.New(cfg, store, geoLookup, logger)

			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			srv.StartScheduler(ctx)

			httpServer := &http.Server{
				Addr:              cfg.ListenAddr,
				Handler:           srv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}

			errCh := make(chan error, 1)
			go func() {
				logger.Info("VantaProbe server listening", "addr", cfg.ListenAddr, "storage", cfg.StorageDSN)
				if sErr := httpServer.ListenAndServe(); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
					errCh <- sErr
				}
				close(errCh)
			}()

			select {
			case <-ctx.Done():
				logger.Info("shutting down VantaProbe server")
				shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = httpServer.Shutdown(shutCtx)
				srv.StopScheduler()
				return nil
			case sErr := <-errCh:
				srv.StopScheduler()
				return fmt.Errorf("server listen error: %w", sErr)
			}
		},
	}

	f := cmd.Flags()
	f.StringVarP(&configPath, "config", "c", "", "Path to YAML server config file")
	f.StringVar(&listenAddr, "listen", "", "HTTP listen address override (default :8080)")
	f.StringVar(&storageDriver, "storage-driver", "", "Storage driver: sqlite, postgres, sqlite+clickhouse, postgres+clickhouse")
	f.StringVar(&storageDSN, "dsn", "", "Database DSN/path override (default vantaprobe.db)")
	f.StringVar(&clickhouseURL, "clickhouse-url", "", "ClickHouse HTTP endpoint (for *+clickhouse hybrid drivers)")
	f.StringVar(&agentToken, "agent-token", "", "Shared Bearer token required for agent WebSocket connections")
	f.StringVar(&adminToken, "admin-token", "", "Shared Bearer token required for admin task dispatch API")

	return cmd
}
