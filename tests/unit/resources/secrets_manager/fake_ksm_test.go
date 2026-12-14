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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	secretsmanager "github.com/Keeper-Security/terraform-provider-commander/internal/provider/resources/secrets_manager"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// fakeApp is an application as the fake vault holds it.
type fakeApp struct {
	UID, Name string
	Shares    map[string]bool // secret UID -> editable
	Users     map[string]bool
}

type ksmResult struct {
	status int
	body   string
}

// fakeKSM is a fake Service Mode for the Secrets Manager application commands.
// Like Commander 18.1.12 it answers success to a `share add` for a secret that
// is not in its cache (it only logs a warning), and it keeps a count of the
// commands it was sent.
type fakeKSM struct {
	t  *testing.T
	mu sync.Mutex

	apps    map[string]*fakeApp
	cached  map[string]bool // secret UIDs in Commander's cache
	nextUID int
	reqs    map[string]ksmResult
	log     []string

	failShare map[string]bool // `share add` of this secret answers a plain 500
	failUser  map[string]bool // `app share` with this email answers a plain 500
	failGet   bool            // `app get` answers a plain 500
}

func newFakeKSM(t *testing.T) *fakeKSM {
	return &fakeKSM{
		t:         t,
		apps:      map[string]*fakeApp{},
		cached:    map[string]bool{"S1": true, "S2": true, "S3": true},
		reqs:      map[string]ksmResult{},
		failShare: map[string]bool{},
		failUser:  map[string]bool{},
	}
}

func (f *fakeKSM) start() *api.ApiManager {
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

func (f *fakeKSM) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/executecommand-async":
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(body, &req)
		id := f.run(req.Command)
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

func ok(message string, data any) ksmResult {
	b, _ := json.Marshal(map[string]any{"status": "success", "message": message, "data": data})
	return ksmResult{http.StatusOK, string(b)}
}

func err500(msg string) ksmResult {
	b, _ := json.Marshal(map[string]any{"status": "error", "error": msg})
	return ksmResult{http.StatusInternalServerError, string(b)}
}

// flag returns the value of --name='value' (or --name value) in words.
func flag(words []string, name string) string {
	for i, w := range words {
		if strings.HasPrefix(w, name+"=") {
			return strings.Trim(strings.TrimPrefix(w, name+"="), `'`)
		}
		if w == name && i+1 < len(words) {
			return words[i+1]
		}
	}
	return ""
}

func (f *fakeKSM) run(command string) string {
	words := strings.Fields(command)
	for i := range words {
		words[i] = strings.Trim(words[i], `'`)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, command)
	id := fmt.Sprintf("req-%d", len(f.log))
	f.reqs[id] = f.apply(words)
	return id
}

// sent counts the commands that start with prefix.
func (f *fakeKSM) sent(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.log {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeKSM) appCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.apps)
}

func (f *fakeKSM) apply(words []string) ksmResult {
	if len(words) < 3 || words[0] != "secrets-manager" {
		return ok("done", nil)
	}
	key := words[1] + " " + words[2]
	switch key {
	case "app create":
		f.nextUID++
		uid := fmt.Sprintf("APP%d", f.nextUID)
		f.apps[uid] = &fakeApp{UID: uid, Name: words[3], Shares: map[string]bool{}, Users: map[string]bool{}}
		return ok(fmt.Sprintf("Application was successfully added (UID: %s)", uid), nil)
	case "app get":
		a := f.apps[words[3]]
		if f.failGet {
			return err500("Unexpected server error")
		}
		if a == nil {
			return ok("", map[string]any{"error": fmt.Sprintf("Application '%s' not found.", words[3])})
		}
		shares := []any{}
		for s, e := range a.Shares {
			shares = append(shares, map[string]any{"uid": s, "editable": e, "share_type": "SHARE_TYPE_RECORD"})
		}
		users := []any{map[string]any{"username": "owner@example.invalid", "role": "owner"}}
		for u := range a.Users {
			users = append(users, map[string]any{"username": u, "role": "user"})
		}
		return ok("", map[string]any{"app_name": a.Name, "app_uid": a.UID, "client_devices": []any{}, "shares": shares, "users": users})
	case "app share":
		a := f.apps[words[3]]
		email := flag(words, "--email")
		if a == nil || f.failUser[email] {
			return err500("Unexpected server error")
		}
		a.Users[email] = true
		return ok("Record share permissions updated", nil)
	case "share add":
		a := f.apps[flag(words, "--app")]
		secret := flag(words, "--secret")
		if a == nil || f.failShare[secret] {
			return err500("Unexpected server error")
		}
		if !f.cached[secret] {
			// Commander 18.1.12 logs a warning and Service Mode answers success.
			return ok(fmt.Sprintf("Could not resolve secret %q. Run sync-down and try again.", secret), nil)
		}
		a.Shares[secret] = contains(words, "--editable")
		return ok("Successfully added secrets to app uid="+a.UID, nil)
	case "share remove":
		if a := f.apps[flag(words, "--app")]; a != nil {
			delete(a.Shares, flag(words, "--secret"))
		}
		return ok("Successfully removed", nil)
	}
	return ok("done", nil)
}

func contains(words []string, w string) bool {
	for _, x := range words {
		if x == w {
			return true
		}
	}
	return false
}

// --- resource harness ---

func newResource(t *testing.T, am *api.ApiManager) (*secretsmanager.SecretsManagerAppResource, schema.Schema, tftypes.Object) {
	t.Helper()
	r := secretsmanager.NewSecretsManagerAppResource().(*secretsmanager.SecretsManagerAppResource)
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: am}, &resource.ConfigureResponse{})
	var sr resource.SchemaResponse
	r.Schema(context.Background(), resource.SchemaRequest{}, &sr)
	objType := sr.Schema.Type().TerraformType(context.Background()).(tftypes.Object)
	return r, sr.Schema, objType
}

type share struct {
	Secret   string
	Editable bool
}

// appValue builds a resource value; a nil id is unknown (as in a plan).
func appValue(objType tftypes.Object, id any, name string, shares []share, users []string) tftypes.Value {
	shareType := objType.AttributeTypes["shares"].(tftypes.Set)
	entryType := shareType.ElementType.(tftypes.Object)
	sharesVal := tftypes.NewValue(shareType, nil)
	if shares != nil {
		var vals []tftypes.Value
		for _, s := range shares {
			vals = append(vals, tftypes.NewValue(entryType, map[string]tftypes.Value{
				"secret":   tftypes.NewValue(tftypes.String, s.Secret),
				"editable": tftypes.NewValue(tftypes.Bool, s.Editable),
			}))
		}
		sharesVal = tftypes.NewValue(shareType, vals)
	}
	usersType := tftypes.Set{ElementType: tftypes.String}
	usersVal := tftypes.NewValue(usersType, nil)
	if users != nil {
		var vals []tftypes.Value
		for _, u := range users {
			vals = append(vals, tftypes.NewValue(tftypes.String, u))
		}
		usersVal = tftypes.NewValue(usersType, vals)
	}
	idVal := tftypes.NewValue(tftypes.String, tftypes.UnknownValue)
	if id != nil {
		idVal = tftypes.NewValue(tftypes.String, id)
	}
	return tftypes.NewValue(objType, map[string]tftypes.Value{
		"id": idVal, "name": tftypes.NewValue(tftypes.String, name), "shares": sharesVal, "app_users": usersVal,
	})
}

func create(t *testing.T, f *fakeKSM, name string, shares []share, users []string) *resource.CreateResponse {
	t.Helper()
	r, sch, objType := newResource(t, f.start())
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: sch, Raw: tftypes.NewValue(objType, nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch, Raw: appValue(objType, nil, name, shares, users)}}, resp)
	return resp
}

// saved is the state a test reads back.
type saved struct {
	ID     string
	Name   string
	Shares map[string]bool
	Users  []string
}

func stateOf(t *testing.T, st tfsdk.State) *saved {
	t.Helper()
	if st.Raw.IsNull() {
		return nil
	}
	var m secretsmanager.SecretsManagerAppResourceModel
	if d := st.Get(context.Background(), &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	out := &saved{ID: m.Id.ValueString(), Name: m.Name.ValueString(), Shares: map[string]bool{}}
	if !m.Shares.IsNull() {
		var entries []secretsmanager.ShareEntryModel
		m.Shares.ElementsAs(context.Background(), &entries, false)
		for _, e := range entries {
			out.Shares[e.Secret.ValueString()] = e.Editable.ValueBool()
		}
	}
	if !m.AppUsers.IsNull() {
		m.AppUsers.ElementsAs(context.Background(), &out.Users, false)
		sort.Strings(out.Users)
	}
	return out
}

// diagText joins the summaries and details of every error diagnostic.
func diagText(d diag.Diagnostics) string {
	var b strings.Builder
	for _, e := range d.Errors() {
		b.WriteString(e.Summary() + ": " + e.Detail() + "\n")
	}
	return b.String()
}

// seedApp puts an application with shares into the vault, as an earlier apply
// would have left it, and returns its UID.
func (f *fakeKSM) seedApp(name string, shares map[string]bool) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextUID++
	uid := fmt.Sprintf("APP%d", f.nextUID)
	f.apps[uid] = &fakeApp{UID: uid, Name: name, Shares: shares, Users: map[string]bool{}}
	return uid
}

// update runs Update from the state prior to the plan.
func update(t *testing.T, f *fakeKSM, id, name string, prior, planned []share) *resource.UpdateResponse {
	t.Helper()
	r, sch, objType := newResource(t, f.start())
	priorVal := appValue(objType, id, name, prior, nil)
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: sch, Raw: priorVal}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: sch, Raw: appValue(objType, id, name, planned, nil)},
		State: tfsdk.State{Schema: sch, Raw: priorVal},
	}, resp)
	return resp
}
