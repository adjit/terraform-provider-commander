// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder_test

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// runCreate runs Create for a new folder with the given planned records and
// returns the response and the saved state (zero when the state is null).
func runCreate(t *testing.T, vault *fakeFolderVault, planRecords []string) (resource.CreateResponse, savedFolder) {
	t.Helper()
	r := resourceFor(t, vault.start(t))
	sch, objType := getSchema(t)
	plan := tftypes.NewValue(objType, folderValues(nil, planRecords))
	resp := resource.CreateResponse{State: tfsdk.State{Schema: sch, Raw: tftypes.NewValue(objType, nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch, Raw: plan}}, &resp)
	var got savedFolder
	if !resp.State.Raw.IsNull() {
		if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
			t.Fatalf("State.Get: %v", diags)
		}
		sort.Strings(got.Records)
	}
	return resp, got
}

// A link fails after the folder was made: the error is returned, but the folder
// is saved, with the records it really has, so Terraform can replace it.
func TestNewFolderResource_Create_LinkFails_SavesFolderAndActualLinks(t *testing.T) {
	vault := newFakeFolderVault()
	vault.failCommand = func(cmd string) string {
		if strings.HasPrefix(cmd, "nsf-ln ") && strings.Contains(cmd, "'R2'") {
			return "link refused by Keeper"
		}
		return ""
	}
	resp, got := runCreate(t, vault, []string{"R1", "R2"})

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error diagnostic")
	}
	if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "link refused by Keeper") {
		t.Errorf("error detail should carry the cause, got: %s", detail)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("state is null: the created folder would be orphaned")
	}
	if got.Id != fakeFolderID {
		t.Errorf("id = %q, want %q", got.Id, fakeFolderID)
	}
	// R2 was never linked; whether R1 was depends on the order the set was walked.
	linked := vault.linkedRecords()
	if linked["R2"] {
		t.Fatal("test setup: R2 must not be linked")
	}
	if len(got.Records) != len(linked) {
		t.Errorf("records = %v, want what is linked: %v", got.Records, linked)
	}
	for _, rec := range got.Records {
		if !linked[rec] {
			t.Errorf("state lists %s, which is not linked", rec)
		}
	}
	if !resp.State.Raw.IsFullyKnown() {
		t.Errorf("saved state has unknown values: %v", resp.State.Raw)
	}
}

// The re-read fails too: the folder id is still saved, with no records and a
// warning that says why.
func TestNewFolderResource_Create_LinkAndReReadFail_StillSavesFolderID(t *testing.T) {
	vault := newFakeFolderVault()
	vault.failCommand = func(cmd string) string {
		if strings.HasPrefix(cmd, "nsf-ln ") {
			return "link refused by Keeper"
		}
		if strings.HasPrefix(cmd, "nsf-get") {
			return "backend unavailable"
		}
		return ""
	}
	resp, got := runCreate(t, vault, []string{"R1"})

	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error diagnostic")
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Errorf("want one warning about the failed re-read, got %v", resp.Diagnostics)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("state is null: the created folder would be orphaned")
	}
	if got.Id != fakeFolderID {
		t.Errorf("id = %q, want %q", got.Id, fakeFolderID)
	}
	if len(got.Records) != 0 {
		t.Errorf("records = %v, want none (nothing confirmed)", got.Records)
	}
	if !resp.State.Raw.IsFullyKnown() {
		t.Errorf("saved state has unknown values: %v", resp.State.Raw)
	}
}

// The folder itself cannot be created: nothing exists, nothing is saved.
func TestNewFolderResource_Create_MkdirFails_SavesNothing(t *testing.T) {
	vault := newFakeFolderVault()
	vault.failCommand = func(cmd string) string {
		if strings.HasPrefix(cmd, "nsf-mkdir") {
			return "mkdir refused by Keeper"
		}
		return ""
	}
	resp, _ := runCreate(t, vault, []string{"R1"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error diagnostic")
	}
	if !resp.State.Raw.IsNull() {
		t.Errorf("state should stay null when no folder was created, got %v", resp.State.Raw)
	}
}
