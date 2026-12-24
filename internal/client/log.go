package client

import (
	"context"
	"fmt"
	"time"

	"doh-dot-debugger/internal/model"
)

// LogFn receives capture stage events in real time.
type LogFn func(model.LogEntry)

type logContextKey struct{}
type sessionContextKey struct{}

// WithLog attaches a live log callback to the context used by RunQuery.
func WithLog(ctx context.Context, fn LogFn) context.Context {
	return context.WithValue(ctx, logContextKey{}, fn)
}

func withSession(ctx context.Context, s *model.Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, s)
}

// RunQueryWithLog executes a query and streams stage events to fn.
func RunQueryWithLog(ctx context.Context, req model.QueryRequest, fn LogFn) *model.Session {
	return RunQuery(WithLog(ctx, fn), req)
}

func msText(ms float64) string {
	return fmt.Sprintf("%.1f ms", ms)
}

func emitStage(ctx context.Context, stage, level, msg string) {
	e := model.LogEntry{
		Time:    time.Now().Format("15:04:05.000"),
		Stage:   stage,
		Level:   level,
		Message: msg,
	}
	if s, ok := ctx.Value(sessionContextKey{}).(*model.Session); ok && s != nil {
		s.Logs = append(s.Logs, e)
	}
	if fn, ok := ctx.Value(logContextKey{}).(LogFn); ok && fn != nil {
		fn(e)
	}
}

