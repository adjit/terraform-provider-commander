// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package secretsmanager

import (
	"context"
	"errors"
	"fmt"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

func (r *SecretsManagerAppResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state SecretsManagerAppResourceModel

	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.EnsureApiManager(); err != nil {
		resp.Diagnostics.AddError("Provider Configuration Error", err.Error())
		return
	}

	if err := removeApp(ctx, r.ApiManager, state.Id.ValueString()); err != nil {
		resp.Diagnostics.AddError("Delete Secrets Manager App Failed", err.Error())
		return
	}
}

// removeApp removes the application. `secrets-manager app remove` looks the
// application up in Commander's cache only, and answers `Application "..." not
// found.` both when the application is gone and when it is merely missing from
// that cache. The answer alone therefore cannot be taken as "deleted" (the
// application would stay in the vault) or as a failure (a delete of something
// already gone would fail). On "not found" the cache is refreshed with a forced
// sync and the applications are listed:
//
//   - the application is not listed: it is gone, the delete is done;
//   - it is listed: the remove is sent once more;
//   - if that answers "not found" again (it may be the resend of a remove that
//     had landed), sync and list once more: not listed is done, still listed is
//     an error.
//
// Any other error is returned as it is.
func removeApp(ctx context.Context, apiManager *api.ApiManager, appUID string) error {
	command := fmt.Sprintf("%s remove '%s' --force", CmdPrefix, appUID)
	const summary = "Unable to remove Secrets Manager application"

	_, err := apiManager.ExecuteCommand(ctx, command, summary)
	if !errors.Is(err, api.ErrResourceNotFound) {
		return err
	}

	listed, lerr := listedAfterSync(ctx, apiManager, appUID)
	if lerr != nil {
		return fmt.Errorf("%w; checking whether the application is still in the vault failed: %v", err, lerr)
	}
	if !listed {
		return nil
	}

	_, err = apiManager.ExecuteCommand(ctx, command, summary)
	if !errors.Is(err, api.ErrResourceNotFound) {
		return err
	}

	listed, lerr = listedAfterSync(ctx, apiManager, appUID)
	if lerr != nil {
		return fmt.Errorf("%w; checking whether the application is still in the vault failed: %v", err, lerr)
	}
	if listed {
		return fmt.Errorf("Secrets Manager application %s is still in the vault after a forced sync, but app remove answered not found twice: %w", appUID, err)
	}
	return nil
}

// listedAfterSync forces a sync-down, so that Commander's cache matches the
// vault, and reports whether `app list` shows the application.
func listedAfterSync(ctx context.Context, apiManager *api.ApiManager, appUID string) (bool, error) {
	if err := utils.SyncDown(ctx, apiManager); err != nil {
		return false, err
	}
	resp, err := apiManager.ExecuteCommand(ctx, fmt.Sprintf("%s list --format json", CmdPrefix), "Unable to list Secrets Manager applications")
	if err != nil {
		return false, err
	}
	switch data := resp.Data.(type) {
	case []any:
		for _, row := range data {
			if m, ok := row.(map[string]any); ok && m["app_uid"] == appUID {
				return true, nil
			}
		}
		return false, nil
	case map[string]any:
		// With no application Commander answers {"applications": [], "message": "No Applications to list."}.
		if apps, ok := data["applications"].([]any); ok && len(apps) == 0 {
			return false, nil
		}
	}
	return false, fmt.Errorf("unexpected answer to %s list: %v", CmdPrefix, resp.Data)
}
