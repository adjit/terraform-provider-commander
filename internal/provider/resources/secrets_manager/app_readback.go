// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package secretsmanager

import (
	"context"
	"fmt"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// readApp runs `app get '<uid>' --format json` and parses the answer.
// Commander answers an application it cannot find with {"error": ...}.
func readApp(ctx context.Context, apiManager *api.ApiManager, appUID string) (*GetAppResponse, error) {
	command := fmt.Sprintf("%s get '%s' --format json", CmdPrefix, appUID)
	resp, err := apiManager.ExecuteCommand(ctx, command, "Unable to read Secrets Manager application")
	if err != nil {
		return nil, err
	}
	if m, ok := resp.Data.(map[string]any); ok {
		if e, ok := m["error"]; ok {
			return nil, fmt.Errorf("unable to read Secrets Manager application %s: %v", appUID, e)
		}
	}
	if resp.Data == nil {
		return nil, fmt.Errorf("unable to read Secrets Manager application %s: empty answer", appUID)
	}
	var info GetAppResponse
	if err := utils.UnmarshalApiResponse(resp.Data, &info); err != nil {
		return nil, fmt.Errorf("unable to read Secrets Manager application %s: %w", appUID, err)
	}
	if info.AppUID == "" {
		return nil, fmt.Errorf("unable to read Secrets Manager application %s: answer without app_uid", appUID)
	}
	return &info, nil
}

// sharesOf maps the secret UIDs shared with the application to their editable flag.
func sharesOf(info *GetAppResponse) map[string]bool {
	out := make(map[string]bool, len(info.Shares))
	for _, s := range info.Shares {
		out[s.UID] = s.Editable
	}
	return out
}

// confirmedShares keeps the shares in believed that the application really has,
// with the editable flag it really has.
func confirmedShares(info *GetAppResponse, believed []ShareEntryModel) []ShareEntryModel {
	actual := sharesOf(info)
	var kept []ShareEntryModel
	for _, s := range believed {
		if editable, ok := actual[s.Secret.ValueString()]; ok {
			kept = append(kept, ShareEntryModel{Secret: s.Secret, Editable: types.BoolValue(editable)})
		}
	}
	return kept
}

// confirmedUsers keeps the emails in believed that the application really lists
// as users (the owner is not one of them, as in Read).
func confirmedUsers(info *GetAppResponse, believed []string) []string {
	actual := make(map[string]bool, len(info.Users))
	for _, u := range info.Users {
		if u.Role != "owner" {
			actual[u.Username] = true
		}
	}
	var kept []string
	for _, e := range believed {
		if actual[e] {
			kept = append(kept, e)
		}
	}
	return kept
}

// setShares stores shares in m.Shares (null when there are none, as Read does).
func setShares(ctx context.Context, m *SecretsManagerAppResourceModel, shares []ShareEntryModel) diag.Diagnostics {
	objType := types.ObjectType{AttrTypes: shareEntryAttrTypes}
	if len(shares) == 0 {
		m.Shares = types.SetNull(objType)
		return nil
	}
	set, diags := types.SetValueFrom(ctx, objType, shares)
	m.Shares = set
	return diags
}

// setUsers stores emails in m.AppUsers (null when there are none, as Read does).
func setUsers(ctx context.Context, m *SecretsManagerAppResourceModel, emails []string) diag.Diagnostics {
	if len(emails) == 0 {
		m.AppUsers = types.SetNull(types.StringType)
		return nil
	}
	set, diags := types.SetValueFrom(ctx, types.StringType, emails)
	m.AppUsers = set
	return diags
}

// saveHalfMadeApp is called when Create made the application and a later step
// (sharing a secret, adding a user) failed. Without it nothing would be saved,
// the application would stay in the vault unknown to Terraform, and the next
// apply would try to create it again, which Commander refuses as a duplicate
// name.
//
// The application is saved with the shares and users that app get shows it
// really has, of those Create had added. A share add can answer success without
// sharing anything, so what Create believes it added is not trusted. If the
// read fails, the application is saved with no shares and no users. The error
// is returned, so Terraform marks the resource tainted and replaces it on the
// next apply: Delete removes the saved application and Create makes it again.
// That loses nothing, because this provider creates no client devices or
// tokens for the application.
func saveHalfMadeApp(ctx context.Context, apiManager *api.ApiManager, resp *resource.CreateResponse,
	data SecretsManagerAppResourceModel, addedShares []ShareEntryModel, addedUsers []string, cause error) {
	appUID := data.Id.ValueString()

	keptShares, keptUsers := []ShareEntryModel(nil), []string(nil)
	saved := "the shares and users that app get shows it really has"
	if info, rerr := readApp(ctx, apiManager, appUID); rerr != nil {
		saved = fmt.Sprintf("no shares and no users, because reading it back with app get failed (%v), so what it really has is not known", rerr)
	} else {
		keptShares, keptUsers = confirmedShares(info, addedShares), confirmedUsers(info, addedUsers)
	}

	partial := SecretsManagerAppResourceModel{Id: data.Id, Name: data.Name}
	diags := setShares(ctx, &partial, keptShares)
	diags.Append(setUsers(ctx, &partial, keptUsers)...)
	resp.Diagnostics.Append(diags...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &partial)...)
	resp.Diagnostics.AddError("Create Secrets Manager App Failed", fmt.Sprintf(
		"%s\n\nThe application %s was created, so it was saved to state with %s. "+
			"Terraform marks it tainted and replaces it on the next apply (this provider creates no client devices or tokens for it, so nothing else is lost).",
		cause, appUID, saved))
}
