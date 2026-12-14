// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package secretsmanager_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	secretsmanager "github.com/Keeper-Security/terraform-provider-commander/internal/provider/resources/secrets_manager"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// delFake is a fake Service Mode that keeps the vault apart from Commander's
// cache. Like Commander 18.1.12, `app remove` and `app list` see only the
// cache, and `sync-down -f` refreshes it.
type delFake struct {
	t  *testing.T
	mu sync.Mutex

	vault  map[string]bool // application UIDs in the vault
	cached map[string]bool // application UIDs in Commander's cache

	// noRemove: `app remove` answers "not found" and removes nothing.
	// ghostRemove: a remove of a cached application removes it but still
	// answers "not found" (as the resend of a remove that had landed would).
	noRemove, ghostRemove bool
	failSync, failList    bool
	failRemoveOther       bool // `app remove` answers a plain 500 that is not "not found"

	log  []string
	reqs map[string]delResult
}

type delResult struct {
	status int
	body   string
}

func newDelFake(t *testing.T) *delFake {
	return &delFake{t: t, vault: map[string]bool{}, cached: map[string]bool{}, reqs: map[string]delResult{}}
}

func (f *delFake) seed(uid string, inCache bool) {
	f.vault[uid] = true
	f.cached[uid] = inCache
}

func (f *delFake) start() *api.ApiManager {
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	f.t.Cleanup(srv.Close)
	return &api.ApiManager{
		ServiceModeUrl:         srv.URL,
		ServiceModeApiKey:      "test-key",
		HttpClient:             srv.Client(),
		RequestTimeout:         20 * time.Second,
		RetryInitialInterval:   time.Millisecond,
		RetryBackoffMultiplier: 1,
	}
}

func (f *delFake) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/executecommand-async":
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(body, &req)
		f.mu.Lock()
		f.log = append(f.log, req.Command)
		id := fmt.Sprintf("req-%d", len(f.log))
		f.reqs[id] = f.apply(req.Command)
		f.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"success":true,"request_id":%q,"status":"queued"}`, id)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/result/"):
		f.mu.Lock()
		res, ok := f.reqs[strings.TrimPrefix(r.URL.Path, "/result/")]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(res.status)
		_, _ = w.Write([]byte(res.body))
	default:
		f.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func delOK(data any) delResult {
	b, _ := json.Marshal(map[string]any{"status": "success", "message": "ok", "data": data})
	return delResult{http.StatusOK, string(b)}
}

func delErr(msg string) delResult {
	b, _ := json.Marshal(map[string]any{"status": "error", "error": msg})
	return delResult{http.StatusInternalServerError, string(b)}
}

func (f *delFake) apply(command string) delResult {
	switch {
	case strings.HasPrefix(command, "sync-down"):
		if f.failSync {
			return delErr("Unexpected server error")
		}
		f.cached = map[string]bool{}
		for uid := range f.vault {
			f.cached[uid] = true
		}
		return delOK(nil)
	case strings.Contains(command, "app list"):
		if f.failList {
			return delErr("Unexpected server error")
		}
		rows := []any{}
		for uid := range f.cached {
			rows = append(rows, map[string]any{"app_name": "n-" + uid, "app_uid": uid, "records": 0, "folders": 0, "devices": 0})
		}
		if len(rows) == 0 {
			return delOK(map[string]any{"applications": []any{}, "message": "No Applications to list."})
		}
		return delOK(rows)
	case strings.Contains(command, "app remove"):
		uid := strings.Trim(strings.Fields(command)[3], `'`)
		notFound := delErr(fmt.Sprintf("Application %q not found.", uid))
		switch {
		case f.failRemoveOther:
			return delErr("Unexpected server error")
		case !f.cached[uid] || f.noRemove:
			return notFound
		case f.ghostRemove:
			delete(f.vault, uid)
			delete(f.cached, uid)
			return notFound
		}
		delete(f.vault, uid)
		delete(f.cached, uid)
		return delOK(nil)
	}
	return delOK(nil)
}

func (f *delFake) count(substr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.log {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

func (f *delFake) del(uid string) *resource.DeleteResponse {
	f.t.Helper()
	r := secretsmanager.NewSecretsManagerAppResource().(*secretsmanager.SecretsManagerAppResource)
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: f.start()}, &resource.ConfigureResponse{})
	var sr resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &sr)
	objType := sr.Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	shareType := objType.AttributeTypes["shares"]
	usersType := objType.AttributeTypes["app_users"]
	raw := tftypes.NewValue(objType, map[string]tftypes.Value{
		"id":        tftypes.NewValue(tftypes.String, uid),
		"name":      tftypes.NewValue(tftypes.String, "n-"+uid),
		"shares":    tftypes.NewValue(shareType, nil),
		"app_users": tftypes.NewValue(usersType, nil),
	})
	resp := &resource.DeleteResponse{State: tfsdk.State{Schema: sr.Schema, Raw: raw}}
	r.Delete(context.Background(), resource.DeleteRequest{State: tfsdk.State{Schema: sr.Schema, Raw: raw}}, resp)
	return resp
}

func TestDelete_Listed_RemovedOnFirstSend_NoSync(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", true)
	resp := f.del("APP1")
	if resp.Diagnostics.HasError() || f.vault["APP1"] {
		t.Fatalf("want the application removed, vault=%v err=%v", f.vault, resp.Diagnostics)
	}
	if f.count("sync-down") != 0 || f.count("app list") != 0 || f.count("app remove") != 1 {
		t.Errorf("commands = %v, want one app remove and nothing else", f.log)
	}
}

func TestDelete_NotInCache_SyncsThenRemoves(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", false) // in the vault, missing from Commander's cache
	resp := f.del("APP1")
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if f.vault["APP1"] {
		t.Fatal("the application is still in the vault: a cache miss was taken for 'already gone'")
	}
	if f.count("sync-down -f") != 1 || f.count("app list") != 1 || f.count("app remove") != 2 {
		t.Errorf("commands = %v, want remove, sync-down -f, list, remove", f.log)
	}
}

func TestDelete_AlreadyGone_NotListed_IsDone(t *testing.T) {
	f := newDelFake(t) // not in the vault at all
	resp := f.del("APP1")
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if f.count("app remove") != 1 || f.count("sync-down -f") != 1 || f.count("app list") != 1 {
		t.Errorf("commands = %v, want remove, sync-down -f, list and no second remove", f.log)
	}
}

func TestDelete_NotFoundTwice_StillListed_IsError(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", true)
	f.noRemove = true
	resp := f.del("APP1")
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error: the application is still in the vault")
	}
	if !f.vault["APP1"] {
		t.Fatal("test setup: the application should still be in the vault")
	}
	if f.count("app remove") != 2 || f.count("sync-down -f") != 2 || f.count("app list") != 2 {
		t.Errorf("commands = %v, want remove, sync, list, remove, sync, list", f.log)
	}
	if text := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(text, "APP1") {
		t.Errorf("error %q should name the application", text)
	}
}

func TestDelete_SecondRemoveLandedButAnswersNotFound_IsDone(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", false)
	f.ghostRemove = true
	resp := f.del("APP1")
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if f.vault["APP1"] {
		t.Fatal("the application should be gone")
	}
	if f.count("app remove") != 2 || f.count("app list") != 2 {
		t.Errorf("commands = %v, want remove, sync, list, remove, sync, list", f.log)
	}
}

func TestDelete_SyncFails_IsError_NoSecondRemove(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", false)
	f.failSync = true
	resp := f.del("APP1")
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	if f.count("app remove") != 1 || f.count("app list") != 0 {
		t.Errorf("commands = %v, want a single remove and no list", f.log)
	}
}

func TestDelete_ListFails_IsError_NoSecondRemove(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", false)
	f.failList = true
	resp := f.del("APP1")
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	if f.count("app remove") != 1 {
		t.Errorf("commands = %v, want a single remove", f.log)
	}
}

func TestDelete_OtherError_IsError_NoSync(t *testing.T) {
	f := newDelFake(t)
	f.seed("APP1", true)
	f.failRemoveOther = true
	resp := f.del("APP1")
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	if f.count("sync-down") != 0 || f.count("app list") != 0 {
		t.Errorf("commands = %v, want no sync or list for an error that is not 'not found'", f.log)
	}
}
