package log

import (
	"context"
	"fmt"
	"os"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var sugar *zap.SugaredLogger

// debug is read on hot paths (one line per checked proxy would be tens of
// thousands of lines), so it is a plain flag set once in Setup.
var debug = true

func init() {
	logger, _ := zap.NewDevelopment()
	defer logger.Sync() // flushes buffer, if any
	sugar = logger.Sugar()
}

// Setup replaces the process logger. The one-shot command never calls it and
// keeps the development logger of init; the service calls it once at start,
// before any goroutine logs: level is debug, info, warn or error, and json
// selects one JSON object per line, which is what the cluster's log pipeline
// parses.
func Setup(level string, json bool) error {
	lvl, err := ParseLevel(level)
	if err != nil {
		return err
	}
	enc := zap.NewProductionEncoderConfig()
	enc.TimeKey = "time"
	enc.EncodeTime = zapcore.ISO8601TimeEncoder
	var encoder zapcore.Encoder
	if json {
		encoder = zapcore.NewJSONEncoder(enc)
	} else {
		enc.EncodeLevel = zapcore.CapitalLevelEncoder
		encoder = zapcore.NewConsoleEncoder(enc)
	}
	core := zapcore.NewCore(encoder, zapcore.Lock(os.Stderr), lvl)
	sugar = zap.New(core).Sugar()
	debug = lvl <= zapcore.DebugLevel
	return nil
}

// ParseLevel reads a level name as Setup takes it.
func ParseLevel(level string) (zapcore.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return zapcore.DebugLevel, nil
	case "", "info":
		return zapcore.InfoLevel, nil
	case "warn", "warning":
		return zapcore.WarnLevel, nil
	case "error":
		return zapcore.ErrorLevel, nil
	}
	return zapcore.InfoLevel, fmt.Errorf("%q is not a log level: want debug, info, warn or error", level)
}

// DebugEnabled lets a caller skip building the fields of a Debug line.
func DebugEnabled() bool { return debug }

// Sync flushes what the logger still holds. Call it before the process ends.
func Sync() { _ = sugar.Sync() }

func Debug(_ context.Context, msg string, args ...interface{}) {
	if debug {
		sugar.Debugw(msg, args...)
	}
}

func Info(_ context.Context, msg string, args ...interface{}) {
	sugar.Infow(msg, args...)
}

func Error(_ context.Context, msg string, args ...interface{}) {
	sugar.Errorw(msg, args...)
}

func Fatal(_ context.Context, msg string, args ...interface{}) {
	sugar.Fatalw(msg, args...)
}

func Warn(_ context.Context, msg string, args ...interface{}) {
	sugar.Warnw(msg, args...)
}
