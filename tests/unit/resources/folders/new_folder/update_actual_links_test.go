// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder_test

import (
	"sort"
	"strings"
	"testing"
)

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// State still lists a link that is already gone (an earlier apply failed after
// removing it). The unlink must not be sent again: Keeper refuses it.
func TestNewFolderResource_Update_StateListsLinkAlreadyRemoved_NotUnlinkedAgain(t *testing.T) {
	vault := newFakeFolderVault("R2", "R3") // R1 was unlinked by the failed apply
	got, resp := runUpdate(t, vault, []string{"R1", "R2", "R3"}, []string{"R3"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	for _, c := range vault.commands() {
		if strings.HasPrefix(c, "nsf-rm ") && strings.Contains(c, "'R1'") {
			t.Errorf("R1 is not linked but an unlink was sent: %s", c)
		}
	}
	if n := countCommands(vault.commands(), "nsf-rm "); n != 1 {
		t.Errorf("nsf-rm calls = %d, want 1 (R2 only)", n)
	}
	if strings.Join(got.Records, ",") != "R3" {
		t.Errorf("records = %v, want [R3]", got.Records)
	}
}

// A record that is already linked is not linked again, even if state does not
// list it.
func TestNewFolderResource_Update_LinkAlreadyPresent_NotLinkedAgain(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2") // state is stale: R2 is already linked
	got, resp := runUpdate(t, vault, []string{"R1"}, []string{"R1", "R2"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	if n := countCommands(vault.commands(), "nsf-ln "); n != 0 {
		t.Errorf("nsf-ln calls = %d, want 0", n)
	}
	if strings.Join(got.Records, ",") != "R1,R2" {
		t.Errorf("records = %v, want [R1 R2]", got.Records)
	}
}

// An unlink that was applied but answered REMOVE_ERROR_ACCESS_DENIED (the same
// answer Keeper gives for a record that is not linked) is a success once the
// folder shows the record gone.
func TestNewFolderResource_Update_UnlinkDeniedButRecordGone_Succeeds(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2")
	vault.failCommand = func(cmd string) string {
		if strings.HasPrefix(cmd, "nsf-rm ") && strings.Contains(cmd, "'R2'") {
			delete(vault.linked, "R2") // applied; the mutex is held by the caller
			return "REMOVE_ERROR_ACCESS_DENIED"
		}
		return ""
	}
	got, resp := runUpdate(t, vault, []string{"R1", "R2"}, []string{"R1"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	if strings.Join(got.Records, ",") != "R1" {
		t.Errorf("records = %v, want [R1]", got.Records)
	}
}

// A real refusal (the record is still linked) still fails, and the state saved
// is what the folder really holds, so the next plan starts from the truth.
func TestNewFolderResource_Update_UnlinkRefused_FailsAndSavesActualLinks(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2", "R3")
	vault.failCommand = func(cmd string) string {
		if strings.HasPrefix(cmd, "nsf-rm ") && strings.Contains(cmd, "'R2'") {
			return "REMOVE_ERROR_ACCESS_DENIED"
		}
		return ""
	}
	got, resp := runUpdate(t, vault, []string{"R1", "R2", "R3"}, []string{"R3"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error: R2 is still linked and Keeper refused the unlink")
	}
	if detail := resp.Diagnostics.Errors()[0].Detail(); !strings.Contains(detail, "REMOVE_ERROR_ACCESS_DENIED") {
		t.Errorf("error should carry Keeper's answer, got: %s", detail)
	}
	if resp.State.Raw.IsNull() {
		t.Fatal("state is null")
	}
	actual := sortedKeys(vault.linkedRecords())
	if strings.Join(got.Records, ",") != strings.Join(actual, ",") {
		t.Errorf("state records = %v, folder holds %v", got.Records, actual)
	}
	if !vault.linkedRecords()["R2"] {
		t.Fatal("test setup: R2 must still be linked")
	}
}

// If the folder cannot be re-read after the failure, the prior state is kept
// and a warning says so.
func TestNewFolderResource_Update_UnlinkRefusedAndReReadFails_KeepsPriorState(t *testing.T) {
	vault := newFakeFolderVault("R1", "R2", "R3")
	gets := 0
	vault.failCommand = func(cmd string) string {
		switch {
		case strings.HasPrefix(cmd, "nsf-rm "):
			return "REMOVE_ERROR_ACCESS_DENIED"
		case strings.HasPrefix(cmd, "nsf-get"):
			gets++
			if gets > 1 { // the first read works out the plan; later ones fail
				return "backend unavailable"
			}
		}
		return ""
	}
	got, resp := runUpdate(t, vault, []string{"R1", "R2", "R3"}, []string{"R3"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("expected an error")
	}
	if resp.Diagnostics.WarningsCount() != 1 {
		t.Errorf("want one warning about the failed re-read, got %v", resp.Diagnostics)
	}
	if strings.Join(got.Records, ",") != "R1,R2,R3" {
		t.Errorf("records = %v, want the prior state [R1 R2 R3]", got.Records)
	}
}
