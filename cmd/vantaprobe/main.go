package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

const appVersion = "0.4.1"

func main() {
	rootCmd := &cobra.Command{
		Use:   "vantaprobe",
		Short: "VantaProbe — global network probing & root-cause diagnostics for game operations",
		Long: `VantaProbe is an open-source Go network probing and root-cause diagnostic tool
tailored for global game operations (Russia, Southeast Asia, Europe).

Use 'vantaprobe probe' for targeted single-layer checks (DNS, TCP, TLS/DPI, HTTP)
or 'vantaprobe diag' for multi-layer automated failure classification.`,
		SilenceUsage: true,
	}

	rootCmd.AddCommand(
		newProbeCmd(),
		newDiagCmd(),
		newDoctorCmd(),
		newServerCmd(),
		newAgentCmd(),
		newVersionCmd(),
	)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print VantaProbe version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("vantaprobe %s\n", appVersion)
		},
	}
}
