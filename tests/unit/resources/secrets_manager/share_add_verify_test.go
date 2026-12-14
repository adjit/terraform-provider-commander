// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package secretsmanager_test

import (
	"strings"
	"testing"
)

func TestCreate_ShareAddedButNotListed_Fails(t *testing.T) {
	f := newFakeKSM(t)
	f.cached["S2"] = false // Commander answers success to the share add and shares nothing
	resp := create(t, f, "app1", []share{{"S1", false}, {"S2", false}}, nil)
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error: S2 was reported as shared but the application does not list it")
	}
	text := diagText(resp.Diagnostics)
	if !strings.Contains(text, "S2") || strings.Contains(text, "S1,") {
		t.Errorf("error %q should name S2 and only S2", text)
	}
	st := stateOf(t, resp.State)
	if st == nil {
		t.Fatal("the created application should be saved (tainted), not lost")
	}
	if _, there := st.Shares["S2"]; there {
		t.Errorf("saved share S2 that does not exist: %v", st.Shares)
	}
	if !contains(keys(st.Shares), "S1") {
		t.Errorf("saved shares = %v, want S1", st.Shares)
	}
}

func TestCreate_SharesAllListed_ReadsBackOnce(t *testing.T) {
	f := newFakeKSM(t)
	resp := create(t, f, "app1", []share{{"S1", false}, {"S2", true}}, nil)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %s", diagText(resp.Diagnostics))
	}
	if n := f.sent("secrets-manager app get"); n != 1 {
		t.Errorf("app get sent %d times, want 1", n)
	}
}

func TestCreate_NoShares_NoReadBack(t *testing.T) {
	f := newFakeKSM(t)
	resp := create(t, f, "app1", nil, []string{"a@example.invalid"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %s", diagText(resp.Diagnostics))
	}
	if n := f.sent("secrets-manager app get"); n != 0 {
		t.Errorf("app get sent %d times, want 0", n)
	}
}

func TestUpdate_ShareAddedButNotListed_Fails(t *testing.T) {
	f := newFakeKSM(t)
	f.cached["S2"] = false
	id := f.seedApp("app1", map[string]bool{"S1": false})
	resp := update(t, f, id, "app1", []share{{"S1", false}}, []share{{"S1", false}, {"S2", false}})
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error: S2 was reported as shared but the application does not list it")
	}
	if text := diagText(resp.Diagnostics); !strings.Contains(text, "S2") {
		t.Errorf("error %q should name S2", text)
	}
	if st := stateOf(t, resp.State); st == nil || len(st.Shares) != 1 || !contains(keys(st.Shares), "S1") {
		t.Errorf("state after a failed update = %+v, want the prior state (S1 only)", st)
	}
	if n := f.sent("secrets-manager app get"); n != 1 {
		t.Errorf("app get sent %d times, want 1", n)
	}
}

func TestUpdate_ShareAddedAndListed_Succeeds(t *testing.T) {
	f := newFakeKSM(t)
	id := f.seedApp("app1", map[string]bool{"S1": false})
	resp := update(t, f, id, "app1", []share{{"S1", false}}, []share{{"S1", false}, {"S2", true}})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %s", diagText(resp.Diagnostics))
	}
	if st := stateOf(t, resp.State); st == nil || len(st.Shares) != 2 {
		t.Errorf("state = %+v, want 2 shares", st)
	}
	if n := f.sent("secrets-manager app get"); n != 1 {
		t.Errorf("app get sent %d times, want 1", n)
	}
}

func TestUpdate_OnlyRemovesShares_NoReadBack(t *testing.T) {
	f := newFakeKSM(t)
	id := f.seedApp("app1", map[string]bool{"S1": false, "S2": false})
	resp := update(t, f, id, "app1", []share{{"S1", false}, {"S2", false}}, []share{{"S1", false}})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %s", diagText(resp.Diagnostics))
	}
	if n := f.sent("secrets-manager app get"); n != 0 {
		t.Errorf("app get sent %d times, want 0", n)
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
