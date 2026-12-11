// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder

import (
	"context"
	"errors"
	"fmt"

	commonnewfolder "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/new_folder"
	folderutils "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/utils"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
	"github.com/hashicorp/terraform-plugin-framework/resource"
)

func (r *NewFolderResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state NewFolderResourceModel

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

	// nsf-rmdir trashes the folder with everything in it, records that are
	// only linked here included. GuardedDeleteFolder syncs, unlinks the
	// records that are also in another folder, verifies that only the
	// folder's own records remain and only then runs rmdir.
	folderUID := state.Id.ValueString()
	unlink := func(record string) error {
		return folderutils.UnlinkRecordNsf(ctx, r.ApiManager, CmdNsfRm, folderUID, record)
	}
	rmdir := func() error {
		command := fmt.Sprintf("%s '%s' %s %s", CmdNsfRmdir, folderUID, utils.FlagForce, utils.FlagQuiet)
		_, err := r.ApiManager.ExecuteCommand(ctx, command, folderutils.ErrOpDelete)
		return err
	}
	if err := commonnewfolder.GuardedDeleteFolder(ctx, r.ApiManager, folderUID, unlink, rmdir); err != nil {
		resp.Diagnostics.AddError(folderutils.ErrSummaryDeleteFailed, err.Error())
		// The resource stays in state. Record what the folder really holds,
		// when the guard could read it, so the next plan starts from that.
		var nd *commonnewfolder.FolderNotDeletedError
		if errors.As(err, &nd) && nd.Known {
			if set, serr := folderutils.FolderRecordsToSet(ctx, nd.Contents.Records); serr == nil {
				state.Records = set
				resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			}
		}
		return
	}
}
