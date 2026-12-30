package free_proxy_lists_net

import (
	"context"
	"github.com/siriusfreak/free-proxy-collector/internal/collection"
	"github.com/siriusfreak/free-proxy-collector/internal/collection/common"
	"github.com/siriusfreak/free-proxy-collector/pkg/log"
	"net"
	"strconv"
	"strings"

	"github.com/antchfx/htmlquery"
	"golang.org/x/net/html"
)

const (
	xPath = "/html/body/div[1]/div[2]/table/tbody/tr"
)

type Navigator interface {
	LoadFirstPage(url string) error
	LoadNextPage() error
	GetPage() (string, error)
	IsCaptcha() (bool, error)
	BypassCaptcha(ctx context.Context, reCaptchaByPasser common.ReCaptchaByPasser) error
}

type Parser struct {
}

var validTags = map[string]struct{}{
	"Odd":  {},
	"Even": {},
}

func New() *Parser {
	return &Parser{}
}

func parseLine(ctx context.Context, tr *html.Node) (collection.Proxy, error) {
	res := collection.Proxy{}
	curChild := tr.FirstChild
	childInd := 0
	var err error
	for curChild != nil {
		txt := htmlquery.InnerText(curChild)
		switch childInd {
		case 0:
			txt = txt[strings.Index(txt, ")")+1:]
			res.IP = net.ParseIP(txt)
		case 1:
			res.Port, err = strconv.Atoi(txt)
			if err != nil {
				log.Warn(ctx, "cannot convert port")
				continue
			}
		case 2:
			res.Type = collection.ParseProxyType(txt)
		case 3:
			res.AnonymousLevel = collection.ParseAnonymousLevel(txt)
		case 4:
			res.Country = strings.Trim(txt, " ")
		}

		childInd++
		curChild = curChild.NextSibling
	}

	return res, nil
}

func (c *Parser) Parse(ctx context.Context, page string) ([]collection.Proxy, error) {
	res := make([]collection.Proxy, 0)

	doc, err := htmlquery.Parse(strings.NewReader(page))
	if err != nil {
		return nil, err
	}

	trs := htmlquery.Find(doc, xPath)
	for _, tr := range trs {
		goodLine := false
		for _, attr := range tr.Attr {
			if _, ok := validTags[attr.Val]; ok {
				goodLine = true
				break
			}
		}

		if goodLine {
			cur, err := parseLine(ctx, tr)
			if err != nil {
				log.Warn(ctx, "Parse error")
			} else {
				res = append(res, cur)
			}

		}
	}

	return res, err
}
