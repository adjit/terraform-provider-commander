// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
)

// Bodies as Commander 18.1.12 Service Mode writes them (service/util/throttle.py).
const (
	bodyServiceLimit = `{"status":"error","error":"Service rate limit exceeded: 60 per 1 minute","result_code":"rate_limited"}`
	bodyThrottled    = `{"status":"error","error":"Too Many Requests","result_code":"throttled"}`
	bodyEdge429      = `{"status":"error","error":"Request throttled","result_code":"429"}`
)

// fakeServiceMode accepts every submit and answers result polls with result(n),
// n counting the polls from 1. It returns the server and the submit and poll counts.
func fakeServiceMode(t *testing.T, result func(n int32) (int, string)) (*httptest.Server, *int32, *int32) {
	t.Helper()
	var submits, polls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/executecommand-async":
			atomic.AddInt32(&submits, 1)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"success":true,"request_id":"req-1","status":"queued"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/result/req-1":
			status, body := result(atomic.AddInt32(&polls, 1))
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &submits, &polls
}

func fastClient(srv *httptest.Server) *api.ApiManager {
	return &api.ApiManager{
		ServiceModeUrl:         srv.URL,
		ServiceModeApiKey:      "test-key",
		HttpClient:             srv.Client(),
		RequestTimeout:         20 * time.Second,
		RetryMaxAttempts:       5,
		RetryInitialInterval:   time.Millisecond,
		RetryBackoffMultiplier: 1,
		RetryMaxInterval:       time.Millisecond,
	}
}

// A stored throttled result is final: asking again returns the same 429, so it
// is returned at once and the error says it was Keeper that throttled.
func TestExecuteCommand_KeeperThrottledResultIsNotPolledAgain(t *testing.T) {
	for _, body := range []string{bodyThrottled, bodyEdge429} {
		srv, submits, polls := fakeServiceMode(t, func(int32) (int, string) { return http.StatusTooManyRequests, body })
		_, err := fastClient(srv).ExecuteCommand(context.Background(), "sync-down -f", "Unable to perform sync down")
		if err == nil {
			t.Fatal("expected an error")
		}
		if !errors.Is(err, api.ErrKeeperThrottled) || errors.Is(err, api.ErrServiceRateLimited) {
			t.Errorf("error %q: want ErrKeeperThrottled only", err)
		}
		// The text the error has always started with stays.
		if !strings.Contains(err.Error(), "Unable to perform sync down: rate limit exceeded (429): too many requests") {
			t.Errorf("error text changed: %q", err)
		}
		if *submits != 1 || *polls != 1 {
			t.Errorf("submits=%d polls=%d, want 1 and 1 (a stored throttled result is final)", *submits, *polls)
		}
	}
}

// Service Mode's own request limit is still retried like any other 429.
func TestExecuteCommand_ServiceLimitOnPollIsRetried(t *testing.T) {
	srv, submits, polls := fakeServiceMode(t, func(n int32) (int, string) {
		if n <= 2 {
			return http.StatusTooManyRequests, bodyServiceLimit
		}
		return http.StatusOK, `{"status":"success","message":"done","data":null}`
	})
	resp, err := fastClient(srv).ExecuteCommand(context.Background(), "nsf-get x", "Unable to get folder")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Message.String() != "done" {
		t.Errorf("message = %q", resp.Message.String())
	}
	if *submits != 1 || *polls != 3 {
		t.Errorf("submits=%d polls=%d, want 1 and 3", *submits, *polls)
	}
}

func TestSubmitRequest_ServiceLimitErrorNamesTheLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(bodyServiceLimit))
	}))
	defer srv.Close()
	c := fastClient(srv)
	c.RetryMaxAttempts = 2
	_, err := c.SubmitRequest(context.Background(), "sync-down -f", nil)
	if !errors.Is(err, api.ErrServiceRateLimited) {
		t.Fatalf("error %v: want ErrServiceRateLimited", err)
	}
	if !strings.Contains(err.Error(), "rate limit exceeded (429)") || !strings.Contains(err.Error(), "60 per 1 minute") {
		t.Errorf("error text %q", err)
	}
}

// A 429 whose body names no limit keeps the old text and is still retried.
func TestSubmitRequest_429WithoutResultCodeKeepsOldText(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := fastClient(srv)
	c.RetryMaxAttempts = 3
	_, err := c.SubmitRequest(context.Background(), "x", nil)
	if err == nil || err.Error() != "rate limit exceeded (429): too many requests, please retry after some time" {
		t.Errorf("error = %v", err)
	}
	if errors.Is(err, api.ErrServiceRateLimited) || errors.Is(err, api.ErrKeeperThrottled) {
		t.Error("an unclassified 429 must not match either sentinel")
	}
	if calls != 3 {
		t.Errorf("calls = %d, want 3 (still retried)", calls)
	}
}
