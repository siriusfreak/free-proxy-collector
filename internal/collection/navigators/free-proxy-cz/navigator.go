package free_proxy_lists_net

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/chromedp"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/browser"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/common"
)

const (
	reCaptchaPresentXPath     = "body > form > input[type=submit]"
	reCaptchaDataSitekeyXPath = "body > form > div"
	dataSitekeyAttributeName  = "data-sitekey"

	firstPageUrl = "http://free-proxy.cz/"
)

type Navigator struct {
	taskCtx context.Context

	cancellations []func()
}

var (
	errNoReCapthaDataSitekeyFound = errors.New("No ReCaptcha data-sitekey found")
)

// New is the navigator of the one-shot command: a Chrome window on the
// desktop, straight out.
func New(ctx context.Context) *Navigator {
	return NewWithOptions(ctx, browser.Options{})
}

// NewWithOptions starts the browser the options describe. It is stopped by
// Close or when ctx ends.
func NewWithOptions(ctx context.Context, o browser.Options) *Navigator {
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, o.Allocator()...)
	taskCtx, cancelCtx := chromedp.NewContext(allocCtx)

	return &Navigator{
		taskCtx:       taskCtx,
		cancellations: []func(){cancelCtx, cancelAlloc},
	}
}

// Close stops the browser.
func (n *Navigator) Close() {
	for _, c := range n.cancellations {
		c()
	}
}

func (n *Navigator) LoadFirstPage() error {
	return chromedp.Run(n.taskCtx,
		chromedp.Navigate(firstPageUrl),
		chromedp.WaitReady("body"),
	)

}

// nextPageJS finds the link whose text says "Next" and returns its URL, ""
// when there is none.
const nextPageJS = `(() => {
	const a = [...document.querySelectorAll('a[href]')].find(a => a.textContent.includes('Next'));
	return a ? a.href : '';
})()`

func (n *Navigator) LoadNextPage() error {
	var next string
	if err := chromedp.Run(n.taskCtx, chromedp.Evaluate(nextPageJS, &next)); err != nil {
		return err
	}
	if !strings.HasPrefix(next, "http://") && !strings.HasPrefix(next, "https://") {
		return errors.New("Next page not found")
	}
	return chromedp.Run(n.taskCtx,
		chromedp.Navigate(next),
		chromedp.WaitReady("body"),
	)
}

func (n *Navigator) GetPage() (string, error) {
	html := ""
	err := chromedp.Run(n.taskCtx,
		chromedp.OuterHTML("html", &html),
	)
	if err != nil {
		return "", err
	}
	return html, nil
}

func (n *Navigator) IsCaptcha() (bool, error) {
	nodes := make([]*cdp.Node, 0)
	err := chromedp.Run(n.taskCtx,
		chromedp.Nodes(reCaptchaPresentXPath, &nodes, chromedp.AtLeast(0)),
	)
	if err != nil {
		return false, err
	}
	if len(nodes) == 0 {
		return false, nil
	}
	return true, nil
}

func (n *Navigator) BypassCaptcha(ctx context.Context, reCaptchaByPasser common.ReCaptchaByPasser) error {
	var nodes []*cdp.Node
	var curUrl string
	err := chromedp.Run(n.taskCtx,
		chromedp.Nodes(reCaptchaDataSitekeyXPath, &nodes, chromedp.AtLeast(0)),
		chromedp.Location(&curUrl),
	)
	if err != nil {
		return err
	}

	if len(nodes) == 0 {
		return errNoReCapthaDataSitekeyFound
	}

	dataSiteKey, ok := nodes[0].Attribute(dataSitekeyAttributeName)
	if !ok {
		return errNoReCapthaDataSitekeyFound
	}

	requestID, err := reCaptchaByPasser.AddRequest(ctx, curUrl, dataSiteKey)
	if err != nil {
		return err
	}
	googleKey, err := reCaptchaByPasser.WaitForResult(ctx, requestID)
	if err != nil {
		return err
	}

	// The token is the solver's: quoted as a JS string, it cannot be
	// anything else.
	quoted, err := json.Marshal(googleKey)
	if err != nil {
		return err
	}
	err = chromedp.Run(n.taskCtx,
		chromedp.EvaluateAsDevTools("document.getElementById(\"g-recaptcha-response\").value="+string(quoted)+";", nil),
		chromedp.EvaluateAsDevTools("document.querySelector(\"body > form\").submit()", nil),
		chromedp.WaitReady("body"),
	)

	if err != nil {
		return err
	}

	return nil
}
