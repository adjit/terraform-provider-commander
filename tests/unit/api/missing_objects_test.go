// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
)

const (
	bodyRecordNotFound = `{"status":"error","error":"Unexpected error: nsf-rm: Record 'abc' not found"}`
	bodyCannotResolve  = `{"status":"error","error":"Unexpected error: nsf-get: Cannot resolve \"abc\" by name. Use the object UID; run nsf-list to find folder UIDs."}`
	bodyOtherError     = `{"status":"error","error":"Unexpected error: Session token expired; please log in again"}`
)

// failingCommandClient returns a client whose command is accepted and whose
// result is HTTP status with body. calls counts the submitted commands.
func failingCommandClient(t *testing.T, status int, body string) (*api.ApiManager, *int) {
	t.Helper()
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/executecommand-async":
			calls++
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"success":true,"request_id":"req-1","status":"queued","message":"ok"}`))
		case "/result/req-1":
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return &api.ApiManager{
		ServiceModeUrl:         server.URL,
		ServiceModeApiKey:      "test-key",
		HttpClient:             server.Client(),
		RetryInitialInterval:   time.Millisecond,
		RetryBackoffMultiplier: 1,
	}, &calls
}

func TestExecuteDeleteCommand_ObjectAlreadyGone_IsSuccess(t *testing.T) {
	for name, body := range map[string]string{"not found": bodyRecordNotFound, "cannot resolve": bodyCannotResolve} {
		client, calls := failingCommandClient(t, http.StatusInternalServerError, body)
		resp, err := client.ExecuteDeleteCommand(context.Background(), "nsf-rm 'abc' --force", "delete")
		if err != nil || resp == nil || resp.Status != "success" {
			t.Errorf("%s: resp=%v err=%v, want success", name, resp, err)
		}
		if *calls != 1 {
			t.Errorf("%s: command submitted %d times, want 1", name, *calls)
		}
	}
}

func TestExecuteDeleteCommand_OtherErrorsStillFail(t *testing.T) {
	for name, body := range map[string]string{
		"expired session": bodyOtherError,
		"access denied":   `{"status":"error","error":"REMOVE_ERROR_ACCESS_DENIED"}`,
	} {
		client, _ := failingCommandClient(t, http.StatusInternalServerError, body)
		if _, err := client.ExecuteDeleteCommand(context.Background(), "nsf-rm 'abc' --force", "delete"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// ExecuteCommand itself still reports the error, so Read can drop the object
// from state while a plain command still fails.
func TestExecuteCommand_NotFoundStillAnError(t *testing.T) {
	client, _ := failingCommandClient(t, http.StatusInternalServerError, bodyRecordNotFound)
	if _, err := client.ExecuteCommand(context.Background(), "nsf-rm 'abc' --force", "delete"); !errors.Is(err, api.ErrResourceNotFound) {
		t.Errorf("err=%v, want ErrResourceNotFound", err)
	}
}

func TestExecuteCommand_CannotResolveIsResourceNotFound(t *testing.T) {
	client, _ := failingCommandClient(t, http.StatusInternalServerError, bodyCannotResolve)
	_, err := client.ExecuteCommand(context.Background(), "nsf-get 'abc' --format json", "read")
	if !errors.Is(err, api.ErrResourceNotFound) {
		t.Errorf("err=%v, want ErrResourceNotFound", err)
	}
	// An expired session is a different 500 and stays a plain error.
	client, _ = failingCommandClient(t, http.StatusInternalServerError, bodyOtherError)
	_, err = client.ExecuteCommand(context.Background(), "nsf-get 'abc' --format json", "read")
	if err == nil || errors.Is(err, api.ErrResourceNotFound) {
		t.Errorf("err=%v, want a plain error", err)
	}
}
