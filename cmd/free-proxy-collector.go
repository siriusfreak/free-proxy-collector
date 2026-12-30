package main

import (
	"context"

	"github.com/spf13/cobra"
	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/config"
	"github.com/siriusfreak/free-proxy-collector/internal/check"
	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/collector"
	freeProxyCZNavigator "github.com/siriusfreak/free-proxy-collector/internal/collection/navigators/free-proxy-cz"
	freeProxyListsNetNavigator "github.com/siriusfreak/free-proxy-collector/internal/collection/navigators/free-proxy-lists-net"
	freeProxyCZParser "github.com/siriusfreak/free-proxy-collector/internal/collection/parsers/free-proxy-cz"
	freeProxyListsNetParser "github.com/siriusfreak/free-proxy-collector/internal/collection/parsers/free-proxy-lists-net"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/textlists"
	"github.com/siriusfreak/free-proxy-collector/internal/pushers/json"
	"github.com/siriusfreak/free-proxy-collector/pkg/captcha/ru-captcha"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
	"github.com/siriusfreak/free-proxy-collector/pkg/rate-limiter"
)

type Pusher interface {
	Add(result ...collection.Proxy)
	Dump() error
}

var rootCmd = &cobra.Command{
	Use:   "Free Proxy Collector",
	Short: "Application for collect public proxy lists from the internet",
	Long: `
Application for collect public proxy lists from the internet.
You can specify config file with --config flag.
`,
	Run: Parse,
}

func Parse(cmd *cobra.Command, args []string) {
	ctx := cmd.Context()
	cfgFileName := cmd.Flag("config").Value.String()

	// Init config
	cfg, err := config.New(ctx, cfgFileName)
	if err != nil {
		log.Fatal(ctx, "error reading config", zap.Error(err))
	}

	// Init helpers
	rl := rateLimiter.New(ctx, cfg.GetRuCaptchaRateLimit(ctx))
	reCaptchaByPasser := ruCaptcha.New(ctx, cfg.GetRuCaptchaApiKey(ctx), rl, cfg.GetRuCaptchaTimeOut(ctx))

	// Init collectors
	collectorsList := cfg.GetCollectors(ctx)
	collectors := make([]collection.Collector, 0, len(collectorsList))
	for _, c := range collectorsList {
		if src, ok := textlists.ByName(c); ok {
			collectors = append(collectors, src)
			continue
		}
		switch c {
		case "free-proxy-lists-net":
			collectors = append(collectors, collector.New(c, freeProxyListsNetNavigator.New(ctx), freeProxyListsNetParser.New(), reCaptchaByPasser,
				cfg.GetCollectorTimeout(ctx, c), cfg.GetCaptchaBypassTries(ctx, c), cfg.GetCaptchaBypassTimeout(ctx, c), cfg.GetPageOpenTries(ctx, c)))
		case "free-proxy-cz":
			collectors = append(collectors, collector.New(c, freeProxyCZNavigator.New(ctx), freeProxyCZParser.New(), reCaptchaByPasser,
				cfg.GetCollectorTimeout(ctx, c), cfg.GetCaptchaBypassTries(ctx, c), cfg.GetCaptchaBypassTimeout(ctx, c), cfg.GetPageOpenTries(ctx, c)))
		}
	}
	res, err := collection.Collect(ctx, collectors)
	log.Info(ctx, "collecting finished", zap.Int("count", len(res)))

	// Keep only proxies that actually deliver the target.
	if target := cfg.GetCheckTarget(ctx); target != "" && len(res) > 0 {
		alive := check.Validate(ctx, res, target, cfg.GetCheckWorkers(ctx), cfg.GetCheckTimeout(ctx), cfg.GetCheckMaxAlive(ctx))
		log.Info(ctx, "validation finished", zap.Int("alive", len(alive)), zap.Int("total", len(res)))
		res = res[:0]
		for _, a := range alive {
			res = append(res, a.Proxy)
		}
	}

	// Dump data
	var p Pusher
	switch cfg.GetPusherType(ctx) {
	case "json":
		p = json.New[collection.Proxy](cfg.GetPusherFileName(ctx))
	}
	p.Add(res...)
	err = p.Dump()
	if err != nil {
		log.Fatal(ctx, "error dumping results", zap.Error(err))
	}
}
func main() {
	ctx := context.Background()

	rootCmd.Flags().String("config", "config.yaml", "config file (default is ./config.yaml)")
	// The root command took any arguments before it had a subcommand, and
	// ignored them; it still does. Cobra's own "completion" command would
	// shadow nothing, but it is not wanted either.
	rootCmd.Args = cobra.ArbitraryArgs
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	serveCmd.Flags().String("config", "", "the one-shot command's YAML, read only for its captcha collectors (off when empty)")
	rootCmd.AddCommand(serveCmd)

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		log.Fatal(context.Background(), "error executing root command", zap.Error(err))
	}

}
