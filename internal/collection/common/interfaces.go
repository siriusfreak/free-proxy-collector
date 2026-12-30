package common

import "context"

type ReCaptchaByPasser interface {
	WaitForResult(ctx context.Context, requestID string) (string, error)
	AddRequest(ctx context.Context, pageUrl, dataSiteKey string) (requestID string, err error)
}
