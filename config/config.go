package config

import (
	"context"
	"errors"
	"os"
	"time"

	"go.uber.org/zap"
	"gopkg.in/yaml.v3"

	"github.com/siriusfreak/free-proxy-collector/pkg/log"
)

type Config struct {
	cf *configFile
}

type configFile struct {
	RuCaptcha struct {
		ApiKey    string        `yaml:"apiKey"`
		RateLimit int32         `yaml:"rateLimit"`
		TimeOut   time.Duration `yaml:"timeOut"`
	} `yaml:"ruCaptcha"`
	Collectors []struct {
		Nane                 string        `yaml:"nane"`
		Timeout              time.Duration `yaml:"timeout"`
		PageOpenTries        int32         `yaml:"pageOpenTries"`
		CaptchaBypassTries   int32         `yaml:"captchaBypassTries"`
		CaptchaBypassTimeout time.Duration `yaml:"captchaBypassTimeout"`
	} `yaml:"collectors"`
	Proxy struct {
		Type     string `yaml:"type"`
		FileName string `yaml:"fileName"`
	} `yaml:"proxy"`
	Pusher struct {
		Type     string `yaml:"type"`
		FileName string `yaml:"fileName,omitempty"`
	}
	Check struct {
		Target   string        `yaml:"target"`
		Workers  int           `yaml:"workers"`
		Timeout  time.Duration `yaml:"timeout"`
		MaxAlive int           `yaml:"maxAlive"`
	} `yaml:"check"`
}

var (
	errReadingFile = errors.New("error reading file")
)

func readConfigurationFromFile(ctx context.Context, fileName string) (*configFile, error) {
	c := &configFile{}

	yamlFile, err := os.ReadFile(fileName)
	if err != nil {
		log.Error(ctx, "Error reading file", zap.Error(err), zap.String("fileName", fileName))
		return nil, errReadingFile
	}
	err = yaml.Unmarshal(yamlFile, c)
	if err != nil {
		log.Error(ctx, "Error unmarshal file", zap.Error(err), zap.String("fileName", fileName))
		return nil, errReadingFile
	}

	return c, nil
}

func (c *Config) GetRuCaptchaApiKey(_ context.Context) string {
	return c.cf.RuCaptcha.ApiKey
}

func (c *Config) GetRuCaptchaRateLimit(_ context.Context) int32 {
	return c.cf.RuCaptcha.RateLimit
}

func (c *Config) GetRuCaptchaTimeOut(_ context.Context) time.Duration {
	return c.cf.RuCaptcha.TimeOut
}

func (c *Config) GetPusherType(_ context.Context) string {
	return c.cf.Pusher.Type
}

func (c *Config) GetPusherFileName(_ context.Context) string {
	return c.cf.Pusher.FileName
}

func (c *Config) GetCollectors(_ context.Context) []string {
	var res []string
	for _, collector := range c.cf.Collectors {
		res = append(res, collector.Nane)
	}
	return res
}

func (c *Config) GetCaptchaBypassTimeout(_ context.Context, collectorName string) time.Duration {
	for _, collector := range c.cf.Collectors {
		if collector.Nane == collectorName {
			return collector.CaptchaBypassTimeout
		}
	}
	return 0
}

func (c *Config) GetCaptchaBypassTries(_ context.Context, collectorName string) int32 {
	for _, collector := range c.cf.Collectors {
		if collector.Nane == collectorName {
			return collector.CaptchaBypassTries
		}
	}
	return 0
}

func (c *Config) GetTimeout(_ context.Context) time.Duration {
	return c.cf.RuCaptcha.TimeOut
}

func (c *Config) GetCollectorTimeout(_ context.Context, collectorName string) time.Duration {
	for _, collector := range c.cf.Collectors {
		if collector.Nane == collectorName {
			return collector.Timeout
		}
	}
	return 0
}

func (c *Config) GetPageOpenTries(_ context.Context, collectorName string) int32 {
	for _, collector := range c.cf.Collectors {
		if collector.Nane == collectorName {
			return collector.PageOpenTries
		}
	}
	return 3
}

func (c *Config) GetCheckTarget(_ context.Context) string { return c.cf.Check.Target }

func (c *Config) GetCheckMaxAlive(_ context.Context) int { return c.cf.Check.MaxAlive }

func (c *Config) GetCheckWorkers(_ context.Context) int {
	if c.cf.Check.Workers <= 0 {
		return 32
	}
	return c.cf.Check.Workers
}

func (c *Config) GetCheckTimeout(_ context.Context) time.Duration {
	if c.cf.Check.Timeout <= 0 {
		return 8 * time.Second
	}
	return c.cf.Check.Timeout
}

func New(ctx context.Context, fileName string) (*Config, error) {
	c, err := readConfigurationFromFile(ctx, fileName)
	if err != nil {
		return nil, err
	}
	return &Config{
		cf: c,
	}, nil
}
