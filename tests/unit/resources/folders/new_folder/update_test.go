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

// runUpdate runs Update from stateRecords to planRecords (nil plan records are
// unknown) and returns the saved state and the response. The folder name does
// not change, so no rename is sent.
func runUpdate(t *testing.T, vault *fakeFolderVault, stateRecords, planRecords []string) (savedFolder, resource.UpdateResponse) {
	t.Helper()
	r := resourceFor(t, vault.start(t))
	sch, objType := getSchema(t)
	stateRaw := tftypes.NewValue(objType, folderValues(fakeFolderID, stateRecords))
	resp := resource.UpdateResponse{State: tfsdk.State{Schema: sch, Raw: stateRaw}}
	r.Update(context.Background(), resource.UpdateRequest{
		Plan:  tfsdk.Plan{Schema: sch, Raw: tftypes.NewValue(objType, folderValues(fakeFolderID, planRecords))},
		State: tfsdk.State{Schema: sch, Raw: stateRaw},
	}, &resp)
	var got savedFolder
	if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	sort.Strings(got.Records)
	return got, resp
}

// `records` omitted from the configuration is planned as unknown on update. That
// must leave the links alone and still end with a known value in state.
func TestNewFolderResource_Update_RecordsOmitted_KeepsLinksAndResolvesRecords(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2")
	got, resp := runUpdate(t, vault, []string{"R1", "R2"}, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	if n := countCommands(vault.commands(), "nsf-rm "); n != 0 {
		t.Errorf("nsf-rm calls = %d, want 0: unmanaged records must not be unlinked", n)
	}
	if !resp.State.Raw.IsFullyKnown() {
		t.Errorf("state after Update has unknown values: %v", resp.State.Raw)
	}
	if strings.Join(got.Records, ",") != "R1,R2" {
		t.Errorf("records = %v, want [R1 R2]", got.Records)
	}
}

// Changed `records` are applied and the saved value is what was re-read.
func TestNewFolderResource_Update_RecordsChanged_AppliedAndReRead(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2")
	got, resp := runUpdate(t, vault, []string{"R1", "R2"}, []string{"R2", "R3"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	cmds := vault.commands()
	if countCommands(cmds, "nsf-rm ") != 1 || countCommands(cmds, "nsf-ln ") != 1 {
		t.Errorf("want one unlink and one link, got %v", cmds)
	}
	if last := cmds[len(cmds)-1]; !strings.HasPrefix(last, "nsf-get") {
		t.Errorf("last command = %q, want the nsf-get re-read", last)
	}
	if strings.Join(got.Records, ",") != "R2,R3" {
		t.Errorf("records = %v, want [R2 R3]", got.Records)
	}
}

// An empty set is a real request to unlink everything.
func TestNewFolderResource_Update_RecordsEmptySet_UnlinksAll(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2")
	got, resp := runUpdate(t, vault, []string{"R1", "R2"}, []string{})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	if n := countCommands(vault.commands(), "nsf-rm "); n != 2 {
		t.Errorf("nsf-rm calls = %d, want 2", n)
	}
	if len(got.Records) != 0 {
		t.Errorf("records = %v, want none", got.Records)
	}
}

// Create re-reads the folder too, so omitted `records` is known after apply.
func TestNewFolderResource_Create_RecordsOmitted_ResolvedAfterApply(t *testing.T) {
	vault := newFakeFolderVault()
	r := resourceFor(t, vault.start(t))
	sch, objType := getSchema(t)
	plan := tftypes.NewValue(objType, folderValues(nil, nil))
	resp := resource.CreateResponse{State: tfsdk.State{Schema: sch, Raw: tftypes.NewValue(objType, nil)}}
	r.Create(context.Background(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch, Raw: plan}}, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create failed: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsFullyKnown() {
		t.Errorf("state after Create has unknown values: %v", resp.State.Raw)
	}
	var got savedFolder
	if diags := resp.State.Get(context.Background(), &got); diags.HasError() {
		t.Fatalf("State.Get: %v", diags)
	}
	if got.Id != fakeFolderID {
		t.Errorf("id = %q, want %q", got.Id, fakeFolderID)
	}
}
