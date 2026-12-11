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
	guardBodyQueueFull      = `{"status":"error","error":"queue is full"}`
	guardBodyServerError    = `{"status":"error","error":"Unexpected error: something broke"}`
	guardNoShortcutSentence = "No Nested Share Folder shortcut records found"
	guardBodyFolderNotFound = `{"status":"error","error":"Cannot find any Nested Share Folder object with UID FID-1"}`
)

// guardVault stands in for Commander Service Mode for the delete guard. It
// holds one folder (fakeFolderID) with linked records and subfolders, knows
// which records Commander also has in another folder, and trashes the folder
// with every record still in it on nsf-rmdir, as a real account does.
type guardVault struct {
	mu         sync.Mutex
	exists     bool
	linked     map[string]bool
	elsewhere  map[string]bool // record is also in another folder
	subfolders []string
	trashed    []string // records deleted by nsf-rmdir

	// otherShortcuts are records of other folders that are in two folders,
	// listed by an unfiltered nsf-shortcut list.
	otherShortcuts []string
	// shortcutMode answers the n-th nsf-shortcut (1-based, either form):
	// "" as Commander does; otherwise see shortcutAnswer.
	shortcutMode   func(n int) string
	shortcuts      int
	beforeShortcut func(n int) // runs, under the lock, before the n-th nsf-shortcut is answered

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
		v.shortcuts++
		n := v.shortcuts
		if v.beforeShortcut != nil {
			v.beforeShortcut(n)
		}
		mode := ""
		if v.shortcutMode != nil {
			mode = v.shortcutMode(n)
		}
		jsonForm := strings.Contains(cmd, "--format")
		switch mode {
		case "queue-full":
			return v.fail(idx, http.StatusServiceUnavailable, guardBodyQueueFull)
		case "server-error":
			return v.fail(idx, http.StatusInternalServerError, guardBodyServerError)
		case "invalid-json":
			return v.fail(idx, http.StatusBadRequest, guardBodyInvalidJSON)
		case "bad-request-other":
			return v.fail(idx, http.StatusBadRequest, `{"status":"error","error":"Invalid argument"}`)
		}
		if jsonForm && len(v.shortcutRows()) == 0 && mode == "" {
			// Commander logs a sentence; Service Mode cannot parse it as JSON.
			return v.fail(idx, http.StatusBadRequest, guardBodyInvalidJSON)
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
		mode := ""
		if v.shortcutMode != nil {
			mode = v.shortcutMode(v.shortcuts)
		}
		return v.shortcutAnswer(strings.Contains(cmd, "--format"), mode)
	}
	return "ok", nil
}

// shortcutRows is what an unfiltered `nsf-shortcut list --format json`
// lists: every record in two or more folders (call with the lock held).
func (v *guardVault) shortcutRows() []interface{} {
	rows := []interface{}{}
	for _, r := range v.otherShortcuts {
		rows = append(rows, map[string]interface{}{"record_uid": r, "record_title": "secret title " + r,
			"folders": []interface{}{
				map[string]interface{}{"folder_uid": "HOME", "name": "home"},
				map[string]interface{}{"folder_uid": "OTHER", "name": "other"},
			}})
	}
	for _, r := range sortedGuardKeys(v.linked) {
		if v.elsewhere[r] {
			rows = append(rows, map[string]interface{}{"record_uid": r, "record_title": "secret title " + r,
				"folders": []interface{}{
					map[string]interface{}{"folder_uid": "HOME", "name": "home"},
					map[string]interface{}{"folder_uid": fakeFolderID, "name": "Engineering"},
				}})
		}
	}
	return rows
}

// shortcutAnswer is the success answer of nsf-shortcut (call with the lock
// held). Modes: "null" no data; "garbage" a body that is not a list;
// "no-uid" a row without record_uid; "one-folder" a row with one folder;
// "not-this-folder" a row for a record of the folder without the folder;
// "plain-other" a plain answer that is not the sentence; "plain-extra" the
// sentence with another line; "plain-data" the sentence with data.
func (v *guardVault) shortcutAnswer(jsonForm bool, mode string) (string, interface{}) {
	if !jsonForm {
		switch mode {
		case "plain-other":
			return "Record UID   Record Title   Folders", nil
		case "plain-extra":
			return guardNoShortcutSentence + `
Syncing folders`, nil
		case "plain-data":
			return guardNoShortcutSentence, []interface{}{}
		}
		if len(v.shortcutRows()) == 0 {
			return guardNoShortcutSentence, nil
		}
		return "Record UID   Record Title   Folders", nil
	}
	rows := v.shortcutRows()
	first := ""
	for _, r := range sortedGuardKeys(v.linked) {
		first = r
		break
	}
	switch mode {
	case "null":
		return "ok", nil
	case "garbage":
		return "ok", "No Nested Share Folder shortcut records found"
	case "no-uid":
		return "ok", append(rows, map[string]interface{}{"record_title": "secret title X",
			"folders": []interface{}{map[string]interface{}{"folder_uid": "HOME"}, map[string]interface{}{"folder_uid": "OTHER"}}})
	case "one-folder":
		return "ok", append(rows, map[string]interface{}{"record_uid": "X1",
			"folders": []interface{}{map[string]interface{}{"folder_uid": "HOME"}}})
	case "not-this-folder":
		return "ok", []interface{}{map[string]interface{}{"record_uid": first,
			"folders": []interface{}{map[string]interface{}{"folder_uid": "HOME"}, map[string]interface{}{"folder_uid": "OTHER"}}}}
	}
	return "ok", rows
}

// trashedLinks are records trashed by nsf-rmdir that were also in another
// folder: the loss the guard exists to prevent.
func (v *guardVault) trashedLinks() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for _, r := range v.trashed {
		if v.elsewhere[r] {
			out = append(out, r)
		}
	}
	return out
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
		case strings.HasPrefix(c, "nsf-shortcut") && strings.Contains(c, "--format"):
			out = append(out, "shortcut")
		case strings.HasPrefix(c, "nsf-shortcut"):
			out = append(out, "shortcut-plain")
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
	assertNotDeletedError(t, resp, "1 record(s) [R2]", "after unlinking, it still holds")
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

// assertDeletedWithOwn checks a successful delete: rmdir last and once, no
// record of the folder's own unlinked first, and only own records trashed.
func assertDeletedWithOwn(t *testing.T, v *guardVault, resp *resource.DeleteResponse, cmds []string, own ...string) {
	t.Helper()
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %v", resp.Diagnostics)
	}
	got := guardKinds(cmds)
	if countCommands(cmds, newfolder.CmdNsfRmdir+" ") != 1 || got[len(got)-1] != "rmdir" {
		t.Fatalf("rmdir should be sent once, last: %v", got)
	}
	for _, r := range own {
		for _, k := range got {
			if k == "unlink:"+r {
				t.Errorf("own record %s was unlinked before the delete: %v", r, got)
			}
		}
	}
	if l := v.trashedLinks(); len(l) != 0 {
		t.Fatalf("records that are also in another folder were trashed: %v", l)
	}
	trashed := append([]string(nil), v.trashed...)
	sort.Strings(trashed)
	if strings.Join(trashed, ",") != strings.Join(own, ",") {
		t.Errorf("trashed = %v, want the folder's own records %v", trashed, own)
	}
}

// A record only in this folder is the folder's own: no refusal, no unlink,
// it goes to the trash with the folder. Commander has no record in two
// folders, so the JSON listing fails and the plain one gives the sentence.
func TestDeleteGuard_OnlyHereRecord_NoShortcutsAnywhere_FolderDeleted(t *testing.T) {
	v := newGuardVault("R1")
	v.elsewhere["R1"] = false
	resp, cmds := runDelete(t, v, []string{"R1"})
	assertDeletedWithOwn(t, v, resp, cmds, "R1")
	want := "sync,get,list,shortcut,shortcut-plain,sync,get,list,shortcut,shortcut-plain,rmdir"
	if got := strings.Join(guardKinds(cmds), ","); got != want {
		t.Errorf("commands = %s, want %s", got, want)
	}
	for _, c := range cmds {
		if strings.HasPrefix(c, "nsf-shortcut") && strings.Contains(c, fakeFolderID) {
			t.Errorf("shortcut listing must be unfiltered: %s", c)
		}
	}
}

// Other folders have records in two folders; this folder's record is not
// listed, so it is the folder's own.
func TestDeleteGuard_OnlyHereRecord_OtherShortcutsListed_FolderDeleted(t *testing.T) {
	v := newGuardVault("R1")
	v.elsewhere["R1"] = false
	v.otherShortcuts = []string{"X1", "X2"}
	resp, cmds := runDelete(t, v, []string{"R1"})
	assertDeletedWithOwn(t, v, resp, cmds, "R1")
	want := "sync,get,list,shortcut,sync,get,list,shortcut,rmdir"
	if got := strings.Join(guardKinds(cmds), ","); got != want {
		t.Errorf("commands = %s, want %s", got, want)
	}
}

// Links are unlinked first, the own record stays in place, then the check
// is repeated (no record is in two folders any more, so the JSON listing
// fails and the plain one gives the sentence) and rmdir sent last.
func TestDeleteGuard_MixLinkedAndOwn_UnlinkLinksThenRmdir(t *testing.T) {
	v := newGuardVault("R1", "R2", "R3")
	v.elsewhere["R2"] = false // R2 is the folder's own
	resp, cmds := runDelete(t, v, []string{"R1", "R2", "R3"})
	assertDeletedWithOwn(t, v, resp, cmds, "R2")
	want := "sync,get,list,shortcut,unlink:R1,unlink:R3,sync,get,list,shortcut,shortcut-plain,rmdir"
	if got := strings.Join(guardKinds(cmds), ","); got != want {
		t.Errorf("commands = %s, want %s", got, want)
	}
	if v.linked["R1"] || v.linked["R3"] {
		t.Errorf("links still in the folder: %v", sortedGuardKeys(v.linked))
	}
}

// Any answer that does not prove where the records are refuses before any
// change: no unlink, no rmdir, nothing trashed.
func TestDeleteGuard_ShortcutLookupNotProven_Refused(t *testing.T) {
	invalidThen := func(second string) func(int) string {
		return func(n int) string {
			if n == 1 {
				return "invalid-json"
			}
			return second
		}
	}
	always := func(mode string) func(int) string { return func(int) string { return mode } }
	for _, tc := range []struct {
		name      string
		shortcuts []string // other folders' shortcut records
		mode      func(n int) string
		plain     bool // a plain listing is expected after the JSON one
	}{
		{"queue full", nil, always("queue-full"), false},
		{"server error", nil, always("server-error"), false},
		{"other bad request", nil, always("bad-request-other"), false},
		{"json null data", nil, always("null"), false},
		{"json not a list", nil, always("garbage"), false},
		{"json row without record_uid", []string{"X1"}, always("no-uid"), false},
		{"json row with one folder", []string{"X1"}, always("one-folder"), false},
		{"invalid json then plain error", nil, invalidThen("server-error"), true},
		{"invalid json then plain other text", nil, invalidThen("plain-other"), true},
		{"invalid json then sentence with another line", nil, invalidThen("plain-extra"), true},
		{"invalid json then sentence with data", nil, invalidThen("plain-data"), true},
		// Records are in two folders, but the JSON form failed anyway: the
		// plain listing is a table, not the sentence.
		{"invalid json while shortcuts exist", []string{"X1"}, invalidThen(""), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newGuardVault("R1", "R2")
			v.elsewhere["R2"] = false
			v.otherShortcuts = tc.shortcuts
			v.shortcutMode = tc.mode
			resp, cmds := runDelete(t, v, []string{"R1", "R2"})
			assertNoRmdir(t, cmds)
			assertNotDeletedError(t, resp, "could not confirm", "cannot verify which of its records")
			if n := countCommands(cmds, newfolder.CmdNsfRm+" "); n != 0 {
				t.Errorf("unlink sent: %v", guardKinds(cmds))
			}
			want := "sync,get,list,shortcut"
			if tc.plain {
				want += ",shortcut-plain"
			}
			if got := strings.Join(guardKinds(cmds), ","); got != want {
				t.Errorf("commands = %s, want %s", got, want)
			}
			if len(v.trashed) != 0 || !v.exists {
				t.Errorf("folder or records were deleted")
			}
		})
	}
}

// A record of the folder listed in two other folders but not this one
// contradicts the folder read: refused.
func TestDeleteGuard_NotThisFolderRow_Refused(t *testing.T) {
	v := newGuardVault("R1")
	v.shortcutMode = func(int) string { return "not-this-folder" }
	resp, cmds := runDelete(t, v, []string{"R1"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "listed in other folders but not in this one")
	if n := countCommands(cmds, newfolder.CmdNsfRm+" "); n != 0 {
		t.Errorf("unlink sent: %v", guardKinds(cmds))
	}
}

// The second check, after unlinking, fails: no rmdir although the links
// are already unlinked.
func TestDeleteGuard_SecondLookupFails_NoRmdir(t *testing.T) {
	v := newGuardVault("R1", "R2")
	v.elsewhere["R2"] = false
	v.shortcutMode = func(n int) string {
		if n >= 2 {
			return "server-error"
		}
		return ""
	}
	resp, cmds := runDelete(t, v, []string{"R1", "R2"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "could not confirm again", "1 record(s) were unlinked")
	if len(v.trashed) != 0 || !v.linked["R2"] {
		t.Errorf("own record lost: trashed=%v", v.trashed)
	}
}

// An own record linked into another folder between the two checks must not
// go to the trash.
func TestDeleteGuard_OwnRecordLinkedElsewhereMeanwhile_NoRmdir(t *testing.T) {
	v := newGuardVault("R1", "R2")
	v.elsewhere["R2"] = false
	v.beforeShortcut = func(n int) {
		if n == 2 {
			v.elsewhere["R2"] = true
		}
	}
	resp, cmds := runDelete(t, v, []string{"R1", "R2"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "[R2] are now also in another folder")
}

// A link whose unlink Keeper refuses stays in the folder: it never reaches
// rmdir, even next to an own record.
func TestDeleteGuard_LinkStillInFolder_NeverReachesRmdir(t *testing.T) {
	v := newGuardVault("R1", "R2", "R3")
	v.elsewhere["R2"] = false
	v.rmDenied["R3"] = true
	resp, cmds := runDelete(t, v, []string{"R1", "R2", "R3"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "it still holds 1 record(s) [R3] that are also in another folder", "1 record(s) were unlinked")
	if len(v.trashed) != 0 {
		t.Errorf("records trashed: %v", v.trashed)
	}
}

// A record added to the folder after the first check was not checked: no
// rmdir.
func TestDeleteGuard_RecordAddedDuringDelete_NoRmdir(t *testing.T) {
	v := newGuardVault("R1")
	var once sync.Once
	v.beforeRm = func() { once.Do(func() { v.linked["R9"] = true }) }
	resp, cmds := runDelete(t, v, []string{"R1"})
	assertNoRmdir(t, cmds)
	assertNotDeletedError(t, resp, "[R9] that are also in another folder or were not checked")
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
	assertNotDeletedError(t, resp, "unlinking its records that are also in another folder failed", "1 record(s) [R2]")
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
