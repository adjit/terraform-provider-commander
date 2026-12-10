// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	newfolder "github.com/Keeper-Security/terraform-provider-commander/internal/provider/resources/folders/new_folder"
	"github.com/Keeper-Security/terraform-provider-commander/tests/helpers"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

const fakeFolderID = "FID-1"

// fakeFolderVault is a minimal stand-in for the Commander commands the
// commander_new_folder resource runs against one folder: nsf-mkdir creates it,
// nsf-ln and nsf-rm link and unlink records, and nsf-get reports what is
// linked. Like Keeper, nsf-rm answers REMOVE_ERROR_ACCESS_DENIED for a record
// that is not linked. failCommand can make any other command fail with an
// HTTP 500 carrying the returned message.
type fakeFolderVault struct {
	mu          sync.Mutex
	linked      map[string]bool
	cmds        []string
	failCommand func(cmd string) (message string)
}

func newFakeFolderVault(initial ...string) *fakeFolderVault {
	v := &fakeFolderVault{linked: map[string]bool{}}
	for _, r := range initial {
		v.linked[r] = true
	}
	return v
}

// commands returns every command received, in order.
func (v *fakeFolderVault) commands() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.cmds...)
}

// linkedRecords returns the records currently linked to the folder.
func (v *fakeFolderVault) linkedRecords() map[string]bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make(map[string]bool, len(v.linked))
	for r := range v.linked {
		out[r] = true
	}
	return out
}

// recordArg returns the record UID, the first single-quoted argument of
// "nsf-ln 'REC' 'FID'" and "nsf-rm 'REC' --folder='FID' ...".
func recordArg(cmd string) string {
	parts := strings.Split(cmd, "'")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

func (v *fakeFolderVault) start(t *testing.T) *httptest.Server {
	t.Helper()
	server := helpers.StartCommandServerWithResultHook(&helpers.CommandServer{},
		func(cmd string, _ int) (string, interface{}) {
			switch {
			case strings.HasPrefix(cmd, newfolder.CmdNsfMkdir):
				return fakeFolderID, nil
			case strings.HasPrefix(cmd, "nsf-get"):
				v.mu.Lock()
				defer v.mu.Unlock()
				recs := []interface{}{}
				for r := range v.linked {
					recs = append(recs, map[string]interface{}{"record_uid": r})
				}
				return "ok", map[string]interface{}{"folder_uid": fakeFolderID, "name": "Engineering", "records": recs}
			}
			return "ok", nil
		},
		func(cmd string, _ int) (int, []byte) {
			v.mu.Lock()
			defer v.mu.Unlock()
			v.cmds = append(v.cmds, cmd)
			if v.failCommand != nil {
				if msg := v.failCommand(cmd); msg != "" {
					return http.StatusInternalServerError, []byte(`{"status":"error","error":"` + msg + `"}`)
				}
			}
			switch {
			case strings.HasPrefix(cmd, newfolder.CmdNsfLn+" "):
				v.linked[recordArg(cmd)] = true
			case strings.HasPrefix(cmd, newfolder.CmdNsfRm+" "):
				rec := recordArg(cmd)
				if !v.linked[rec] {
					return http.StatusInternalServerError, []byte(`{"status":"error","error":"REMOVE_ERROR_ACCESS_DENIED"}`)
				}
				delete(v.linked, rec)
			}
			return 0, nil
		})
	t.Cleanup(server.Close)
	return server
}

// resourceFor returns the resource wired to server.
func resourceFor(t *testing.T, server *httptest.Server) *newfolder.NewFolderResource {
	t.Helper()
	am := &api.ApiManager{
		ServiceModeUrl:    server.URL,
		ServiceModeApiKey: "key",
		HttpClient:        server.Client(),
	}
	r := newfolder.NewNewFolderResource().(*newfolder.NewFolderResource)
	r.Configure(context.Background(), resource.ConfigureRequest{ProviderData: am}, &resource.ConfigureResponse{})
	return r
}

// folderValues builds plan or state values for a folder named "Engineering".
// records nil means unknown, as the framework plans an omitted Optional+Computed
// attribute on update; an empty non-nil slice is an empty set.
func folderValues(id interface{}, records []string) map[string]tftypes.Value {
	v := newPlanStateValues(id, "Engineering", nil)
	setType := tftypes.Set{ElementType: tftypes.String}
	if records == nil {
		v["records"] = tftypes.NewValue(setType, tftypes.UnknownValue)
		return v
	}
	elems := make([]tftypes.Value, 0, len(records))
	for _, r := range records {
		elems = append(elems, tftypes.NewValue(tftypes.String, r))
	}
	v["records"] = tftypes.NewValue(setType, elems)
	return v
}

// savedFolder is the resource state as the tests read it back.
type savedFolder struct {
	Id             string            `tfsdk:"id"`
	Name           string            `tfsdk:"name"`
	FolderLocation *string           `tfsdk:"folder_location"`
	Records        []string          `tfsdk:"records"`
	Share          map[string]string `tfsdk:"share"`
}

// countCommands counts the received commands that start with prefix.
func countCommands(cmds []string, prefix string) int {
	n := 0
	for _, c := range cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}
