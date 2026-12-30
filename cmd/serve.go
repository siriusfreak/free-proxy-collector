package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/siriusfreak/free-proxy-collector/internal/service"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Run as a service: keep the proxies checked per site and hand them out over an HTTP API",
	Long: `
Run as a service. It reads the public proxy lists, keeps checking which
addresses are proxies and which of those every registered site accepts, and
hands them out one at a time over an HTTP API (docs/API.md), learning from
what the callers report. Configuration comes from FPC_* environment
variables (README.md). FPC_RUCAPTCHA_KEY, or --config with the one-shot
command's YAML, turns on the captcha collectors of proxy-list sites (they need
Chrome: the image's "full" target has it).
`,
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true,
	Run: func(cmd *cobra.Command, _ []string) {
		// A plain line naming what is wrong, not a stack trace: the reader
		// is a pod's log.
		if err := serve(cmd); err != nil {
			log.Sync()
			fmt.Fprintln(os.Stderr, "free-proxy-collector serve:", err)
			os.Exit(1)
		}
	},
}

func serve(cmd *cobra.Command) error {
	settings, err := service.LoadSettings(os.Getenv)
	if err != nil {
		return err
	}
	settings.ConfigFile = cmd.Flag("config").Value.String()
	if err := log.Setup(settings.LogLevel, settings.LogJSON); err != nil {
		return fmt.Errorf("FPC_LOG_LEVEL: %w", err)
	}
	defer log.Sync()
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return service.Run(ctx, settings)
}
