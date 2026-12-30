package collector

import (
	"context"
	"errors"
	"time"

	"go.uber.org/zap"

	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/common"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

// Navigator is what a source's browser driver implements. Method set matches
// the concrete navigators (free-proxy-cz, free-proxy-lists-net).
type Navigator interface {
	LoadFirstPage() error
	LoadNextPage() error
	GetPage() (string, error)
	IsCaptcha() (bool, error)
	BypassCaptcha(ctx context.Context, reCaptchaByPasser common.ReCaptchaByPasser) error
}

type Parser interface {
	Parse(ctx context.Context, page string) ([]collection.Proxy, error)
}

var (
	errPageOpenLimit      = errors.New("page open tries limit reached")
	errCaptchaBypassLimit = errors.New("captcha bypass tries limit reached")
)

type Collector struct {
	name              string
	navigator         Navigator
	parser            Parser
	reCaptchaByPasser common.ReCaptchaByPasser

	timeout              time.Duration
	captchaBypassTries   int32
	captchaBypassTimeout time.Duration
	pageOpenTries        int32
	maxPages             int // 0 = every page the source has
}

// WithMaxPages stops the collector after n pages (0 = no limit): every page
// may cost a captcha.
func (c *Collector) WithMaxPages(n int) *Collector {
	c.maxPages = n
	return c
}

func New(name string, navigator Navigator, parser Parser, reCaptchaByPasser common.ReCaptchaByPasser, timeout time.Duration,
	captchaBypassTries int32, captchaBypassTimeout time.Duration, pageOpenTries int32) *Collector {
	if pageOpenTries <= 0 {
		pageOpenTries = 3
	}
	return &Collector{
		name:                 name,
		navigator:            navigator,
		parser:               parser,
		reCaptchaByPasser:    reCaptchaByPasser,
		timeout:              timeout,
		captchaBypassTries:   captchaBypassTries,
		captchaBypassTimeout: captchaBypassTimeout,
		pageOpenTries:        pageOpenTries,
	}
}

func (c *Collector) GetName() string {
	return c.name
}

// tryNewEntity opens the source's first page and gets past the captcha wall.
func (c *Collector) tryNewEntity(ctx context.Context) error {
	var lastErr error
	for try := int32(0); try < c.pageOpenTries; try++ {
		if err := c.navigator.LoadFirstPage(); err != nil {
			lastErr = err
			log.Error(ctx, "failed to open first page", zap.Error(err))
			continue
		}
		if err := c.tryCaptchaBypass(ctx); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errPageOpenLimit
	}
	return lastErr
}

func (c *Collector) tryCaptchaBypass(ctx context.Context) error {
	for try := int32(0); ; try++ {
		isCaptcha, err := c.navigator.IsCaptcha()
		if err != nil {
			return err
		}
		if !isCaptcha {
			return nil
		}
		if try >= c.captchaBypassTries {
			return errCaptchaBypassLimit
		}
		log.Info(ctx, "captcha found, solving", zap.String("collector", c.name))
		bctx := ctx
		if c.captchaBypassTimeout > 0 {
			var cancel context.CancelFunc
			bctx, cancel = context.WithTimeout(ctx, c.captchaBypassTimeout)
			defer cancel()
		}
		if err := c.navigator.BypassCaptcha(bctx, c.reCaptchaByPasser); err != nil {
			return err
		}
	}
}

func (c *Collector) Collect(ctx context.Context) ([]collection.Proxy, error) {
	res := make([]collection.Proxy, 0)

	if err := c.tryNewEntity(ctx); err != nil {
		return nil, err
	}

	for pages := 1; ; pages++ {
		page, err := c.navigator.GetPage()
		if err != nil {
			return nil, err
		}
		list, err := c.parser.Parse(ctx, page)
		if err != nil {
			return nil, err
		}
		log.Info(ctx, "page parsed", zap.String("collector", c.name), zap.Int("proxies", len(list)))
		res = append(res, list...)

		if c.maxPages > 0 && pages >= c.maxPages {
			break
		}
		if err := c.navigator.LoadNextPage(); err != nil {
			break // no next page: the source is exhausted
		}
		if err := c.tryCaptchaBypass(ctx); err != nil {
			return res, err
		}
	}

	return res, nil
}
