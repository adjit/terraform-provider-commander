// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Commander Service Mode answers HTTP 429 for two different reasons, told
// apart by the result_code field of the JSON body (Commander 18.1.12,
// keepercommander/service/util/throttle.py):
//
//   - "rate_limited": Service Mode's own request limit (Flask-Limiter, per
//     client address and endpoint) refused this HTTP request. Nothing ran;
//     the same request may be sent again after a pause.
//   - "throttled" or "429": the command itself ran and Keeper's servers
//     throttled it (Commander had already waited and retried). For
//     GET /result/<id> this is the stored, final result of the command:
//     asking again returns the same 429 at once.
var (
	ErrServiceRateLimited = errors.New("service mode request limit")
	ErrKeeperThrottled    = errors.New("throttled by Keeper")
)

const (
	resultCodeRateLimited = "rate_limited"
	resultCodeThrottled   = "throttled"
	resultCodeEdge429     = "429"
)

// rateLimitPrefix is the text the provider has always returned for HTTP 429.
// It stays the first part of the message so anything that matches on it keeps
// working.
const rateLimitPrefix = "rate limit exceeded (429): too many requests, please retry after some time"

type errorBody struct {
	Error      string `json:"error"`
	ResultCode any    `json:"result_code"`
}

// resultCodeOf returns the result_code and the error message of a Service Mode
// error body, or "" for both when the body is not JSON.
func resultCodeOf(body []byte) (code, message string) {
	var b errorBody
	if err := json.Unmarshal(body, &b); err != nil {
		return "", ""
	}
	switch v := b.ResultCode.(type) {
	case string:
		code = v
	case float64:
		code = fmt.Sprintf("%d", int(v))
	}
	return strings.ToLower(strings.TrimSpace(code)), strings.TrimSpace(b.Error)
}

// isKeeperThrottleBody reports whether a 429 body is a command's own throttled
// result (as opposed to Service Mode's request limit).
func isKeeperThrottleBody(body []byte) bool {
	code, _ := resultCodeOf(body)
	return code == resultCodeThrottled || code == resultCodeEdge429
}

// rateLimitError builds the error for an HTTP 429 response body. The text
// starts with rateLimitPrefix and adds which limit it was and the message of
// Keeper or Service Mode; errors.Is matches ErrServiceRateLimited or
// ErrKeeperThrottled when the body says which.
func rateLimitError(body []byte) error {
	code, msg := resultCodeOf(body)
	detail := ""
	if msg != "" {
		detail = ": " + truncate(msg, 300)
	}
	switch code {
	case resultCodeRateLimited:
		return fmt.Errorf("%s (Service Mode's own request limit%s): %w", rateLimitPrefix, detail, ErrServiceRateLimited)
	case resultCodeThrottled, resultCodeEdge429:
		return fmt.Errorf("%s (Keeper throttled the command after Commander's own retries%s): %w", rateLimitPrefix, detail, ErrKeeperThrottled)
	default:
		return errors.New(rateLimitPrefix)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
