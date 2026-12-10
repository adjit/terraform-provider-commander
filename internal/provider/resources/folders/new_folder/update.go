// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder

import (
	"context"
	"fmt"

	commonnewfolder "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/new_folder"
	commonfolderutils "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/utils"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/new_share"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func (r *NewFolderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan NewFolderResourceModel
	var state NewFolderResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.EnsureApiManager(); err != nil {
		resp.Diagnostics.AddError(
			utils.ERR_MSG_PROVIDER_CONFIGURATION_ERROR,
			err.Error(),
		)
		return
	}

	if err := utils.SyncDown(ctx, r.ApiManager); err != nil {
		resp.Diagnostics.AddError(utils.ErrSummarySyncDownFailed, err.Error())
		return
	}

	plan.Id = state.Id

	if err := utils.MoveNsfFromSourceToDestination(ctx, r.ApiManager, state.Id.ValueString(), plan.FolderLocation.ValueString(), state.FolderLocation.ValueString()); err != nil {
		resp.Diagnostics.AddError(ErrSummaryNsfMoveFolderFailed, err.Error())
		return
	}

	if !plan.Name.Equal(state.Name) {
		command := fmt.Sprintf(`%s "%s" %s="%s"`, CmdNsfRndir, state.Id.ValueString(), commonfolderutils.FlagName, plan.Name.ValueString())
		if _, err := r.ApiManager.ExecuteCommand(ctx, command, commonfolderutils.ErrOpRename); err != nil {
			resp.Diagnostics.AddError(commonfolderutils.ErrSummaryUpdateFailed, err.Error())
			return
		}
	}

	// Sync the share permissions - share the folder to the users in the share block.
	if err := new_share.SyncSharePermissions(ctx, r.ApiManager, new_share.CmdNsfShareFolder, plan.Id.ValueString(), plan.Share, state.Share); err != nil {
		resp.Diagnostics.AddError(commonfolderutils.ErrSummaryUpdateFailed, err.Error())
		return
	}

	// Link the records to the folder. `records` is Optional+Computed, so when it
	// is omitted from the configuration the framework plans it as unknown on any
	// update. That means "not managed", not "empty": treating it as an empty set
	// would unlink every record from the folder.
	//
	// The links to add and remove are worked out against what the folder really
	// holds, not against prior state. After a failed apply, state can list links
	// that have since been removed (or miss ones that were added), and Keeper
	// refuses to unlink a record that is not linked with
	// REMOVE_ERROR_ACCESS_DENIED, which left the folder stuck.
	if !plan.Records.IsUnknown() {
		folderUID := plan.Id.ValueString()
		actual, err := r.linkedRecords(ctx, folderUID)
		if err != nil {
			resp.Diagnostics.AddError(commonfolderutils.ErrSummaryUpdateFailed, err.Error())
			return
		}
		unlinkFn := func(record string) error {
			err := commonfolderutils.UnlinkRecordNsf(ctx, r.ApiManager, CmdNsfRm, folderUID, record)
			if err == nil || !commonfolderutils.IsRemoveAccessDenied(err) {
				return err
			}
			// Keeper gives the same answer for a record that is no longer linked,
			// for instance when the unlink had already been applied. Re-read once:
			// a record that is gone from the folder counts as unlinked.
			now, rerr := r.linkedRecords(ctx, folderUID)
			if rerr == nil && !setHas(now, record) {
				return nil
			}
			return err
		}
		if err := commonfolderutils.SyncFolderRecords(ctx, r.ApiManager, CmdNsfLn, folderUID, plan.Records, actual, unlinkFn); err != nil {
			r.saveUpdatedFolderAfterError(ctx, &plan, resp, err)
			return
		}
	}

	// Re-read like Create so the Optional+Computed `records` is known after apply.
	if err := refreshFolderFromApi(ctx, r, &plan); err != nil {
		resp.Diagnostics.AddError(commonfolderutils.ErrSummaryUpdateFailed, err.Error())
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// linkedRecords reads the records actually linked into the folder from Commander.
func (r *NewFolderResource) linkedRecords(ctx context.Context, folderUID string) (types.Set, error) {
	apiData, err := commonnewfolder.FetchNsfFolderByNameOrId(ctx, r.ApiManager, folderUID)
	if err != nil {
		return types.SetNull(types.StringType), err
	}
	uids := make([]string, 0, len(apiData.Records))
	for _, rec := range apiData.Records {
		if rec.RecordUID != "" {
			uids = append(uids, rec.RecordUID)
		}
	}
	return commonfolderutils.FolderRecordsToSet(ctx, uids)
}

// setHas reports whether the string set s holds record.
func setHas(s types.Set, record string) bool {
	for _, e := range s.Elements() {
		if e.Equal(types.StringValue(record)) {
			return true
		}
	}
	return false
}

// saveUpdatedFolderAfterError reports cause and saves state with `records` set
// to what the folder actually holds, so the next plan starts from the truth
// instead of from the links a half-applied update left behind. If the re-read
// fails, the prior state is left as it was.
func (r *NewFolderResource) saveUpdatedFolderAfterError(ctx context.Context, plan *NewFolderResourceModel, resp *resource.UpdateResponse, cause error) {
	resp.Diagnostics.AddError(commonfolderutils.ErrSummaryUpdateFailed, cause.Error())
	plan.Records = types.SetNull(types.StringType)
	if err := refreshFolderFromApi(ctx, r, plan); err != nil {
		resp.Diagnostics.AddWarning("Could not re-read the folder after a failed update",
			fmt.Sprintf("State for folder %s was left as it was: %s", plan.Id.ValueString(), err))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}
