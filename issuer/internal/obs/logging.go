package obs

import (
	"io"
	"log/slog"
	"strings"
)

// Fixed log field names (prompt 3 section 8). Never log tokens, credentials, keys or secrets.
const (
	FieldComponent  = "component"
	FieldRequestID  = "request_id"
	FieldAgentID    = "agent_id"
	FieldTenant     = "tenant"
	FieldResult     = "result"
	FieldReasonCode = "reason_code"
)

// NewLogger returns a JSON logger writing to w (stdout in production; never a file).
func NewLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})
	return slog.New(h)
}
