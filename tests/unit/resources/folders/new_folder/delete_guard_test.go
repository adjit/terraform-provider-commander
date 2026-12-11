// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	newfolder "github.com/Keeper-Security/terraform-provider-commander/internal/provider/resources/folders/new_folder"
	"github.com/Keeper-Security/terraform-provider-commander/tests/helpers"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const (
	guardBodyThrottled      = `{"status":"error","error":"Too Many Requests"}`
	guardBodyAccessDenied   = `{"status":"error","error":"REMOVE_ERROR_ACCESS_DENIED"}`
	guardBodyInvalidJSON    = `{"status":"error","error":"Invalid JSON response"}`
	guardBodyFolderNotFound = `{"status":"error","error":"Cannot find any Nested Share Folder object with UID FID-1"}`
)

// guardVault stands in for Commander Service Mode for the delete guard. It
// holds one folder (fakeFolderID) with linked records and subfolders, knows
// which records Commander also has in another folder, and trashes the folder
// with its linked records on nsf-rmdir, as a real account does.
type guardVault struct {
	mu         sync.Mutex
	exists     bool
	linked     map[string]bool
	elsewhere  map[string]bool // record is also in another folder
	subfolders []string
	trashed    []string // records deleted by nsf-rmdir

	// getMode answers the n-th nsf-get (1-based): "" normal, "omit" without
	// the records key, "garbage" a body that is not a folder.
	getMode func(n int) string
	gets    int

	rmDenied map[string]bool // refused, stays linked
	rmFail   map[string]bool // answered 429, not applied
	beforeRm func()          // runs, under the lock, before each nsf-rm is applied

	failLink func(record string) bool // for Create: answered 429, not applied

	cmds   []string
	seen   map[int]bool
	status map[int]int
	bodies map[int][]byte
}

func newGuardVault(linked ...string) *guardVault {
	v := &guardVault{exists: true, linked: map[string]bool{}, elsewhere: map[string]bool{},
		rmDenied: map[string]bool{}, rmFail: map[string]bool{},
		seen: map[int]bool{}, status: map[int]int{}, bodies: map[int][]byte{}}
	for _, r := range linked {
		v.linked[r] = true
		v.elsewhere[r] = true // by default every record lives in another folder too
	}
	return v
}

func (v *guardVault) commands() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.cmds...)
}

func (v *guardVault) fail(idx, code int, body string) (int, []byte) {
	v.status[idx] = code
	v.bodies[idx] = []byte(body)
	return code, v.bodies[idx]
}

// apply runs the side effect of a command once (on its first result poll).
func (v *guardVault) apply(cmd string, idx int) (int, []byte) {
	v.cmds = append(v.cmds, cmd)
	switch {
	case strings.HasPrefix(cmd, "nsf-get"):
		v.gets++
		if !v.exists {
			return v.fail(idx, http.StatusInternalServerError, guardBodyFolderNotFound)
		}
	case strings.HasPrefix(cmd, "nsf-shortcut"):
		any := false
		for r := range v.linked {
			if v.elsewhere[r] {
				any = true
			}
		}
		if !any { // Commander prints a sentence, Service Mode cannot parse it
			return v.fail(idx, http.StatusInternalServerError, guardBodyInvalidJSON)
		}
	case strings.HasPrefix(cmd, newfolder.CmdNsfRm+" "):
		rec := recordArg(cmd)
		if v.beforeRm != nil {
			v.beforeRm()
		}
		if v.rmFail[rec] {
			return v.fail(idx, http.StatusTooManyRequests, guardBodyThrottled)
		}
		if v.rmDenied[rec] || !v.linked[rec] {
			return v.fail(idx, http.StatusInternalServerError, guardBodyAccessDenied)
		}
		delete(v.linked, rec)
	case strings.HasPrefix(cmd, newfolder.CmdNsfRmdir+" "):
		for r := range v.linked {
			v.trashed = append(v.trashed, r)
		}
		v.linked = map[string]bool{}
		v.exists = false
	case strings.HasPrefix(cmd, newfolder.CmdNsfLn+" "):
		rec := recordArg(cmd)
		if v.failLink != nil && v.failLink(rec) {
			return v.fail(idx, http.StatusTooManyRequests, guardBodyThrottled)
		}
		v.linked[rec] = true
		v.elsewhere[rec] = true
	}
	return 0, nil
}

// data is the success payload of a command (after its side effect).
func (v *guardVault) data(cmd string) (string, interface{}) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch {
	case strings.HasPrefix(cmd, newfolder.CmdNsfMkdir):
		v.exists = true
		return fakeFolderID, nil
	case strings.HasPrefix(cmd, "nsf-get"):
		mode := ""
		if v.getMode != nil {
			mode = v.getMode(v.gets)
		}
		switch mode {
		case "garbage":
			return "ok", "The folder could not be shown"
		case "omit":
			return "ok", map[string]interface{}{"folder_uid": fakeFolderID, "name": "Engineering"}
		}
		recs := []interface{}{}
		for _, r := range sortedGuardKeys(v.linked) {
			recs = append(recs, map[string]interface{}{"record_uid": r, "record_name": "secret title " + r})
		}
		return "ok", map[string]interface{}{"folder_uid": fakeFolderID, "name": "Engineering", "records": recs}
	case strings.HasPrefix(cmd, "nsf-list"):
		rows := []interface{}{
			map[string]interface{}{"Item Type": "Folder", "UID": "PARENT", "Title": "Parent"},
		}
		if v.exists {
			rows = append(rows, map[string]interface{}{"Item Type": "Folder", "UID": fakeFolderID, "Title": "Engineering", "Parent/Folder": "PARENT"})
		}
		for _, s := range v.subfolders {
			rows = append(rows, map[string]interface{}{"Item Type": "Folder", "UID": s, "Title": "child", "Parent/Folder": fakeFolderID})
		}
		return "ok", rows
	case strings.HasPrefix(cmd, "nsf-shortcut"):
		rows := []interface{}{}
		for _, r := range sortedGuardKeys(v.linked) {
			if v.elsewhere[r] {
				rows = append(rows, map[string]interface{}{"record_uid": r, "record_title": "secret title " + r,
					"folders": []interface{}{
						map[string]interface{}{"folder_uid": "HOME", "name": "home"},
						map[string]interface{}{"folder_uid": fakeFolderID, "name": "Engineering"},
					}})
			}
		}
		return "ok", rows
	}
	return "ok", nil
}

func sortedGuardKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (v *guardVault) start(t *testing.T) *httptest.Server {
	t.Helper()
	server := helpers.StartCommandServerWithResultHook(&helpers.CommandServer{},
		func(cmd string, idx int) (string, interface{}) { return v.data(cmd) },
		func(cmd string, idx int) (int, []byte) {
			v.mu.Lock()
			defer v.mu.Unlock()
			if v.seen[idx] {
				if code := v.status[idx]; code > 0 {
					return code, v.bodies[idx]
				}
				return 0, nil
			}
			v.seen[idx] = true
			return v.apply(cmd, idx)
		})
	t.Cleanup(server.Close)
	return server
}

// runDelete calls Delete with state holding the folder and records.
func runDelete(t *testing.T, v *guardVault, stateRecords []string) (*resource.DeleteResponse, []string) {
	t.Helper()
	server := v.start(t)
	r := guardResource(t, server)
	sch, objType := getSchema(t)
	if stateRecords == nil {
		stateRecords = []string{}
	}
	prior := tftypes.NewValue(objType, folderValues(fakeFolderID, stateRecords))
	resp := &resource.DeleteResponse{State: tfsdk.State{Schema: sch, Raw: prior.Copy()}}
	r.Delete(context.Background(), resource.DeleteRequest{State: tfsdk.State{Schema: sch, Raw: prior}}, resp)
	return resp, v.commands()
}

// guardKinds maps the command log to short names, for order checks.
func guardKinds(cmds []string) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		switch {
		case strings.HasPrefix(c, "sync-down"):
			out = append(out, "sync")
		case strings.HasPrefix(c, "nsf-get"):
			out = append(out, "get")
		case strings.HasPrefix(c, "nsf-list"):
			out = append(out, "list")
		case strings.HasPrefix(c, "nsf-shortcut"):
			out = append(out, "shortcut")
		case strings.HasPrefix(c, newfolder.CmdNsfRmdir+" "):
			out = append(out, "rmdir")
		case strings.HasPrefix(c, newfolder.CmdNsfRm+" "):
			out = append(out, "unlink:"+recordArg(c))
		case strings.HasPrefix(c, newfolder.CmdNsfLn+" "):
			out = append(out, "ln:"+recordArg(c))
		case strings.HasPrefix(c, newfolder.CmdNsfMkdir):
			out = append(out, "mkdir")
		default:
			out = append(out, c)
		}
	}
	return out
}

func assertNoRmdir(t *testing.T, cmds []string) {
	t.Helper()
	if n := countCommands(cmds, newfolder.CmdNsfRmdir+" "); n != 0 {
		t.Fatalf("nsf-rmdir was sent %d time(s); commands: %v", n, guardKinds(cmds))
	}
}

func assertNotDeletedError(t *testing.T, resp *resource.DeleteResponse, wants ...string) string {
	t.Helper()
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error diagnostic")
	}
	msg := resp.Diagnostics.Errors()[0].Detail()
	if !strings.Contains(msg, "was NOT deleted") {
		t.Errorf("error should say the folder was NOT deleted, got: %s", msg)
	}
	for _, w := range wants {
		if !strings.Contains(msg, w) {
			t.Errorf("error should contain %q, got: %s", w, msg)
		}
	}
	if strings.Contains(msg, "secret title") {
		t.Errorf("error must not show record titles: %s", msg)
	}
	if resp.State.Raw.IsNull() {
		t.Error("state is null: the folder would be dropped although it was not deleted")
	}
	return msg
}

func TestDeleteGuard_LinkedRecords_UnlinkVerifyThenRmdir(t *testing.T) {
	v := newGuardVault("R1", "R2", "R3")
	resp, cmds := runDelete(t, v, []string{"R1", "R2", "R3"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}

	got := strings.Join(guardKinds(cmds), ",")
	want := "sync,get,list,shortcut,unlink:R1,unlink:R2,unlink:R3,sync,get,list,rmdir"
	if got != want {
		t.Fatalf("commands = %s, want %s", got, want)
	}
	if len(v.trashed) != 0 {
		t.Errorf("records trashed with the folder: %v", v.trashed)
	}
	for _, c := range cmds {
		if strings.HasPrefix(c, newfolder.CmdNsfRm+" ") && !strings.Contains(c, "--operation unlink") {
			t.Errorf("record removal is not an unlink: %s", c)
		}
	}
}

func TestDeleteGuard_VerifyStillShowsRecord_NoRmdirAndStateKept(t *testing.T) {
	v := newGuardVault("R1", "R2")
	v.rmDenied["R2"] = true // Keeper refuses; R2 stays linked
	resp, cmds := runDelete(t, v, []string{"R1", "R2"})

	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "1 record(s) [R2]", "not empty after unlinking")
	var got savedFolder
	if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if got.Id != fakeFolderID || strings.Join(got.Records, ",") != "R2" {
		t.Errorf("state = id %q records %v, want %s with [R2] (what the folder holds)", got.Id, got.Records, fakeFolderID)
	}
	if len(v.trashed) != 0 || !v.exists {
		t.Errorf("folder or records were deleted: exists=%v trashed=%v", v.exists, v.trashed)
	}
}

func TestDeleteGuard_RecordsListMissingOrUnparsable_NoRmdir(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode func(n int) string
	}{
		{"missing at first read", func(int) string { return "omit" }},
		{"unparsable at first read", func(int) string { return "garbage" }},
		// First read fine; the verification read after unlinking lacks records.
		{"missing at verification", func(n int) string {
			if n >= 2 {
				return "omit"
			}
			return ""
		}},
		{"unparsable at verification", func(n int) string {
			if n >= 2 {
				return "garbage"
			}
			return ""
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newGuardVault("R1")
			v.getMode = tc.mode
			resp, cmds := runDelete(t, v, []string{"R1"})
			assertNoRmdir(t, cmds)
			assertNotDeletedError(t, resp, "cannot verify")
			if !v.exists || len(v.trashed) != 0 {
				t.Errorf("folder or records were deleted")
			}
		})
	}
}

func TestDeleteGuard_EmptyRecordsListIsEmpty_Rmdir(t *testing.T) {
	v := newGuardVault()
	resp, cmds := runDelete(t, v, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if got := strings.Join(guardKinds(cmds), ","); got != "sync,get,list,sync,get,list,rmdir" {
		t.Errorf("commands = %s", got)
	}
}

func TestDeleteGuard_SubfolderPresent_NoRmdirNoUnlink(t *testing.T) {
	v := newGuardVault("R1")
	v.subfolders = []string{"CHILD-1"}
	resp, cmds := runDelete(t, v, []string{"R1"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "subfolders", "1 subfolder(s) [CHILD-1]")
	if n := countCommands(cmds, newfolder.CmdNsfRm+" "); n != 0 {
		t.Errorf("records were unlinked although the folder cannot be deleted: %v", guardKinds(cmds))
	}
}

func TestDeleteGuard_RecordOnlyInThisFolder_RefusedBeforeAnyUnlink(t *testing.T) {
	v := newGuardVault("R1", "R2")
	v.elsewhere["R2"] = false // R2 lives only here
	resp, cmds := runDelete(t, v, []string{"R1", "R2"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "[R2]", "not shown in any other folder")
	if n := countCommands(cmds, newfolder.CmdNsfRm+" "); n != 0 {
		t.Errorf("unlink sent although a record has no other location: %v", guardKinds(cmds))
	}
}

func TestDeleteGuard_NoRecordElsewhere_ShortcutErrors_Refused(t *testing.T) {
	v := newGuardVault("R1")
	v.elsewhere["R1"] = false // Commander prints "No ... shortcut records found"
	resp, cmds := runDelete(t, v, []string{"R1"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "could not confirm")
	if n := countCommands(cmds, newfolder.CmdNsfRm+" "); n != 0 {
		t.Errorf("unlink sent: %v", guardKinds(cmds))
	}
}

func TestDeleteGuard_FolderAlreadyGone_Success(t *testing.T) {
	v := newGuardVault()
	v.exists = false
	resp, cmds := runDelete(t, v, []string{"R1"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	if got := strings.Join(guardKinds(cmds), ","); got != "sync,get" {
		t.Errorf("commands = %s, want sync,get", got)
	}
}

func TestDeleteGuard_UnlinkFails_NoRmdir(t *testing.T) {
	v := newGuardVault("R1", "R2")
	v.rmFail["R2"] = true
	resp, cmds := runDelete(t, v, []string{"R1", "R2"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "unlinking its records failed", "1 record(s) [R2]")
	if len(v.trashed) != 0 || !v.exists {
		t.Errorf("folder or records were deleted: exists=%v trashed=%v", v.exists, v.trashed)
	}
}

func TestDeleteGuard_UnlinkAlreadyDone_AccessDeniedIsJudgedByVerification(t *testing.T) {
	v := newGuardVault("R1")
	// R1 is in the first read but gone before its unlink, so Keeper refuses
	// it with REMOVE_ERROR_ACCESS_DENIED. The verification read decides.
	var once sync.Once
	v.beforeRm = func() { once.Do(func() { delete(v.linked, "R1") }) }
	resp, cmds := runDelete(t, v, []string{"R1"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	got := guardKinds(cmds)
	if got[len(got)-1] != "rmdir" {
		t.Errorf("rmdir should be last: %v", got)
	}
}

// A create that fails part-way: the folder is made, R1 is linked, the link of
// R2 fails. A later Delete of that folder must not trash it with R1 in it.
// The Delete state here does not list R1: the guard reads what the folder
// really holds rather than trusting state.
func TestDeleteGuard_CreateFailsPartWay_DeleteNeverRmdirsNonEmptyFolder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unlinkWorks bool
	}{
		{"unlink refused", false},
		{"unlink works", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newGuardVault()
			v.exists = false
			v.failLink = func(record string) bool { return record == "R2" }
			server := v.start(t)
			r := guardResource(t, server)
			sch, objType := getSchema(t)

			plan := tftypes.NewValue(objType, folderValues(nil, []string{"R1", "R2"}))
			cresp := resource.CreateResponse{State: tfsdk.State{Schema: sch, Raw: tftypes.NewValue(objType, nil)}}
			r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch, Raw: plan}}, &cresp)
			if !cresp.Diagnostics.HasError() {
				t.Fatal("expected the create to fail")
			}
			v.mu.Lock()
			if !v.exists || !v.linked["R1"] {
				t.Fatal("the partial create should leave the folder with R1 linked")
			}
			if !tc.unlinkWorks {
				v.rmDenied["R1"] = true
			}
			nBefore := len(v.cmds)
			v.mu.Unlock()

			state := tftypes.NewValue(objType, folderValues(fakeFolderID, []string{}))
			dresp := &resource.DeleteResponse{State: tfsdk.State{Schema: sch, Raw: state.Copy()}}
			r.Delete(context.Background(), resource.DeleteRequest{State: tfsdk.State{Schema: sch, Raw: state}}, dresp)
			cmds := v.commands()[nBefore:]

			if len(v.trashed) != 0 {
				t.Fatalf("records trashed with the folder: %v", v.trashed)
			}
			if tc.unlinkWorks {
				if dresp.Diagnostics.HasError() {
					t.Fatalf("unexpected error: %v", dresp.Diagnostics)
				}
				got := strings.Join(guardKinds(cmds), ",")
				if want := "sync,get,list,shortcut,unlink:R1,sync,get,list,rmdir"; got != want {
					t.Errorf("commands = %s, want %s", got, want)
				}
				return
			}
			assertNoRmdir(t, cmds)
			assertNotDeletedError(t, dresp, "[R1]")
		})
	}
}

// guardResource is resourceFor with the API client's 429 retry kept but its
// backoff shortened, so the tests do not wait in real time.
func guardResource(t *testing.T, server *httptest.Server) *newfolder.NewFolderResource {
	t.Helper()
	r := resourceFor(t, server)
	r.ApiManager.RetryInitialInterval = time.Millisecond
	r.ApiManager.RetryMaxInterval = time.Millisecond
	return r
}

// The tainted-replace path: a create that fails part-way saves the folder to
// state (Terraform marks it tainted), and the next apply replaces it, which
// runs Delete on the saved state. That Delete must never send nsf-rmdir while
// the folder still holds R1.
func TestDeleteGuard_TaintedPartialCreate_ReplaceNeverRmdirsNonEmptyFolder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unlinkWorks bool
	}{
		{"unlink refused", false},
		{"unlink works", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newGuardVault()
			v.exists = false
			v.failLink = func(record string) bool { return record == "R2" }
			server := v.start(t)
			r := guardResource(t, server)
			sch, objType := getSchema(t)

			plan := tftypes.NewValue(objType, folderValues(nil, []string{"R1", "R2"}))
			cresp := resource.CreateResponse{State: tfsdk.State{Schema: sch, Raw: tftypes.NewValue(objType, nil)}}
			r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch, Raw: plan}}, &cresp)
			if !cresp.Diagnostics.HasError() || cresp.State.Raw.IsNull() {
				t.Fatalf("expected a failed create with the folder saved to state, got %v", cresp.Diagnostics)
			}
			var saved savedFolder
			if diags := cresp.State.Get(context.Background(), &saved); diags.HasError() {
				t.Fatalf("State.Get: %v", diags)
			}
			if saved.Id != fakeFolderID || strings.Join(saved.Records, ",") != "R1" {
				t.Fatalf("saved state = id %q records %v, want %s with [R1]", saved.Id, saved.Records, fakeFolderID)
			}
			v.mu.Lock()
			if !tc.unlinkWorks {
				v.rmDenied["R1"] = true
			}
			nBefore := len(v.cmds)
			v.mu.Unlock()

			dresp := &resource.DeleteResponse{State: tfsdk.State{Schema: sch, Raw: cresp.State.Raw.Copy()}}
			r.Delete(context.Background(), resource.DeleteRequest{State: cresp.State}, dresp)
			cmds := v.commands()[nBefore:]

			if len(v.trashed) != 0 {
				t.Fatalf("records trashed with the folder: %v", v.trashed)
			}
			if tc.unlinkWorks {
				if dresp.Diagnostics.HasError() {
					t.Fatalf("unexpected error: %v", dresp.Diagnostics)
				}
				got := strings.Join(guardKinds(cmds), ",")
				if want := "sync,get,list,shortcut,unlink:R1,sync,get,list,rmdir"; got != want {
					t.Errorf("commands = %s, want %s", got, want)
				}
				return
			}
			assertNoRmdir(t, cmds)
			assertNotDeletedError(t, dresp, "[R1]")
		})
	}
}
