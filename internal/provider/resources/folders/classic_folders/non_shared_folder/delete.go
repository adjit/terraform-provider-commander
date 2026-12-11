// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package nonsharedfolder

import (
	"context"
	"errors"
	"fmt"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	commonnonsharedfolder "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/classic_folders/non_shared_folder"
	folderutils "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/utils"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

func (r *NonSharedFolderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state NonSharedFolderResourceModel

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

	// Refuse while the folder holds any record: classic rmdir deletes records
	// whose only location is this folder.
	f, err := commonnonsharedfolder.FetchFolderByNameOrId(ctx, r.ApiManager, state.Id.ValueString())
	if errors.Is(err, api.ErrResourceNotFound) {
		return // already gone, after a sync that ran
	}
	if err != nil {
		resp.Diagnostics.AddError(folderutils.ErrSummaryDeleteFailed, fmt.Sprintf("folder %s was NOT deleted: it could not be read to check it holds no records: %s", state.Id.ValueString(), err))
		return
	}
	// Commander always lists `records` for a classic user folder
	// (RecordGetUidCommand._build_folder_json); a folder inside a shared
	// folder gets no list, so it cannot be verified and is refused.
	recs := make([]string, 0, len(f.Records))
	for _, rec := range f.Records {
		recs = append(recs, rec.RecordUID)
	}
	if err := folderutils.ClassicFolderDeleteCheck(state.Id.ValueString(), recs, f.Records != nil); err != nil {
		resp.Diagnostics.AddError(folderutils.ErrSummaryDeleteFailed, err.Error())
		return
	}

	command := fmt.Sprintf("%s '%s' %s %s", folderutils.CmdRmdir, state.Id.ValueString(), utils.FlagForce, utils.FlagQuiet)
	if _, err := r.ApiManager.ExecuteCommand(ctx, command, folderutils.ErrOpDelete); err != nil {
		resp.Diagnostics.AddError(folderutils.ErrSummaryDeleteFailed, err.Error())
		return
	}
}
