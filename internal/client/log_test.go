package client

import (
	"context"
	"testing"

	"doh-dot-debugger/internal/model"
)

func TestRunQueryWithLogStreamsEvents(t *testing.T) {
	var streamed []model.LogEntry
	s := RunQueryWithLog(context.Background(), model.QueryRequest{
		Mode: "unsupported", Endpoint: "https://example.com/dns-query", Name: "example.com", QType: "A",
	}, func(e model.LogEntry) {
		streamed = append(streamed, e)
	})
	if len(s.Logs) == 0 || len(streamed) != len(s.Logs) {
		t.Fatalf("expected session logs and streamed logs to match: session=%d stream=%d", len(s.Logs), len(streamed))
	}
	if s.Logs[0].Stage != "dns" || s.Logs[0].Level != "info" {
		t.Fatalf("unexpected first log: %+v", s.Logs[0])
	}
	last := s.Logs[len(s.Logs)-1]
	if last.Stage != "error" || last.Level != "error" {
		t.Fatalf("unexpected last log: %+v", last)
	}
	if streamed[len(streamed)-1].Message != last.Message {
		t.Fatalf("streamed error message mismatch")
	}
}
