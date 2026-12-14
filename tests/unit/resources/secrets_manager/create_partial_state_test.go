// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package secretsmanager_test

import (
	"strings"
	"testing"
)

func TestCreate_Success_SavesEverything(t *testing.T) {
	f := newFakeKSM(t)
	resp := create(t, f, "app1", []share{{"S1", true}, {"S2", false}}, []string{"a@example.invalid"})
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected error: %s", diagText(resp.Diagnostics))
	}
	st := stateOf(t, resp.State)
	if st == nil || st.ID == "" || len(st.Shares) != 2 || len(st.Users) != 1 {
		t.Fatalf("state = %+v, want the app with 2 shares and 1 user", st)
	}
	if n := f.sent("secrets-manager app get"); n != 1 {
		t.Errorf("app get sent %d times, want 1 (the check after the share steps)", n)
	}
}

func TestCreate_ShareFails_AppSavedWithWhatItHas(t *testing.T) {
	f := newFakeKSM(t)
	f.failShare["S2"] = true
	resp := create(t, f, "app1", []share{{"S1", true}, {"S2", false}, {"S3", false}}, []string{"a@example.invalid"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	st := stateOf(t, resp.State)
	if st == nil {
		t.Fatalf("the created application was not saved to state; error: %s", diagText(resp.Diagnostics))
	}
	if f.appCount() != 1 {
		t.Fatalf("vault holds %d applications, want 1", f.appCount())
	}
	if st.Name != "app1" || st.ID == "" {
		t.Errorf("state = %+v, want id and name", st)
	}
	if len(st.Shares) != 1 || !st.Shares["S1"] {
		t.Errorf("saved shares = %v, want only S1 (editable)", st.Shares)
	}
	if len(st.Users) != 0 {
		t.Errorf("saved users = %v, want none (the user step was never reached)", st.Users)
	}
	text := diagText(resp.Diagnostics)
	for _, want := range []string{"tainted", "replaces", st.ID} {
		if !strings.Contains(text, want) {
			t.Errorf("error %q lacks %q", text, want)
		}
	}
}

func TestCreate_UserFails_AppSavedWithSharesAndNoUser(t *testing.T) {
	f := newFakeKSM(t)
	f.failUser["b@example.invalid"] = true
	resp := create(t, f, "app1", []share{{"S1", false}}, []string{"a@example.invalid", "b@example.invalid"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	st := stateOf(t, resp.State)
	if st == nil {
		t.Fatalf("the created application was not saved to state; error: %s", diagText(resp.Diagnostics))
	}
	if editable, there := st.Shares["S1"]; len(st.Shares) != 1 || !there || editable {
		t.Errorf("saved shares = %v, want S1 (read-only)", st.Shares)
	}
	// The users are added in the order of the set, so only check that no user
	// the vault does not have is saved, and that the failing one is not.
	app := f.apps[st.ID]
	for _, u := range st.Users {
		if !app.Users[u] {
			t.Errorf("saved user %s is not on the application", u)
		}
		if u == "b@example.invalid" {
			t.Errorf("saved the user whose share failed")
		}
	}
}

func TestCreate_SecretNotInCache_ThenLaterStepFails_UnsharedSecretNotSaved(t *testing.T) {
	f := newFakeKSM(t)
	f.cached["S1"] = false // `share add` answers success but shares nothing
	f.failUser["a@example.invalid"] = true
	resp := create(t, f, "app1", []share{{"S1", true}, {"S2", true}}, []string{"a@example.invalid"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	st := stateOf(t, resp.State)
	if st == nil {
		t.Fatal("the created application was not saved to state")
	}
	if _, there := st.Shares["S1"]; there {
		t.Errorf("saved share S1 that the application does not have: %v", st.Shares)
	}
	if !st.Shares["S2"] {
		t.Errorf("saved shares = %v, want S2", st.Shares)
	}
}

func TestCreate_ShareFails_ReadBackFails_AppSavedWithNoShares(t *testing.T) {
	f := newFakeKSM(t)
	f.failShare["S2"] = true
	f.failGet = true
	resp := create(t, f, "app1", []share{{"S1", true}, {"S2", false}}, []string{"a@example.invalid"})
	if !resp.Diagnostics.HasError() {
		t.Fatal("want an error")
	}
	st := stateOf(t, resp.State)
	if st == nil {
		t.Fatalf("the created application was not saved to state; error: %s", diagText(resp.Diagnostics))
	}
	if st.ID == "" || len(st.Shares) != 0 || len(st.Users) != 0 {
		t.Errorf("state = %+v, want the application with no shares and no users", st)
	}
	if text := diagText(resp.Diagnostics); !strings.Contains(text, "no shares and no users") {
		t.Errorf("error %q does not say what was saved", text)
	}
}
