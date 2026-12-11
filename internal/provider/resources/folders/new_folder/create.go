// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package newfolder

import (
	"context"
	"fmt"
	"strings"

	commonnewfolder "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/new_folder"
	folderutils "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/utils"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/new_share"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func (r *NewFolderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data NewFolderResourceModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.EnsureApiManager(); err != nil {
		resp.Diagnostics.AddError(utils.ERR_MSG_PROVIDER_CONFIGURATION_ERROR, err.Error())
		return
	}

	if err := utils.SyncDown(ctx, r.ApiManager); err != nil {
		resp.Diagnostics.AddError(utils.ErrSummarySyncDownFailed, err.Error())
		return
	}

	// Create new folder (Nested Share Folder)
	command := buildCreateNewFolderCommand(&data)
	apiResp, err := r.ApiManager.ExecuteCommand(ctx, command, folderutils.ErrOpCreate)
	if err != nil {
		resp.Diagnostics.AddError(folderutils.ErrSummaryCreateFailed, err.Error())
		return
	}

	data.Id = types.StringValue(string(apiResp.Message))

	// From here on the folder exists in Keeper. A later failure must still save it
	// to state (Terraform then marks it tainted) rather than leave it orphaned.

	// Sync the share permissions - share the folder to the users in the share block.
	if err := new_share.SyncSharePermissions(ctx, r.ApiManager, new_share.CmdNsfShareFolder, data.Id.ValueString(), data.Share, types.MapNull(new_share.ShareEntryAttrType)); err != nil {
		r.saveCreatedFolderAfterError(ctx, &data, resp, err)
		return
	}

	// Link the records to the folder.
	if err := folderutils.LinkRecords(ctx, r.ApiManager, CmdNsfLn, data.Id.ValueString(), data.Records); err != nil {
		r.saveCreatedFolderAfterError(ctx, &data, resp, err)
		return
	}

	if err := refreshFolderFromApi(ctx, r, &data); err != nil {
		r.saveCreatedFolderAfterError(ctx, &data, resp, err)
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// refreshFolderFromApi re-fetches the folder after a change and maps it onto
// data. `records` is Optional+Computed: resolve it to the real, known value
// (re-fetch rather than trust the plan) so an omitted `records` doesn't leave
// the attribute unknown after apply.
func refreshFolderFromApi(ctx context.Context, r *NewFolderResource, data *NewFolderResourceModel) error {
	apiData, err := commonnewfolder.FetchNsfFolderByNameOrId(ctx, r.ApiManager, data.Id.ValueString())
	if err != nil {
		return err
	}
	if err := commonnewfolder.MapResponseToModel(ctx, apiData, data); err != nil {
		return err
	}
	if data.Records.IsUnknown() {
		data.Records = types.SetNull(types.StringType)
	}
	return nil
}

// saveCreatedFolderAfterError reports cause and still saves the folder, which
// already exists in Keeper, to state. With an error diagnostic and a non-null
// state, Terraform records the resource as tainted, so the next apply replaces
// it instead of failing on an orphaned folder it knows nothing about.
// `records` is saved as what the folder actually holds (re-read), never the plan.
func (r *NewFolderResource) saveCreatedFolderAfterError(ctx context.Context, data *NewFolderResourceModel, resp *resource.CreateResponse, cause error) {
	resp.Diagnostics.AddError(folderutils.ErrSummaryCreateFailed, fmt.Sprintf(
		"%s\n\nThe folder %s was created and saved in state; Terraform marks it tainted and replaces it on the next apply.",
		cause, data.Id.ValueString()))

	data.Records = types.SetNull(types.StringType)
	if err := refreshFolderFromApi(ctx, r, data); err != nil {
		// Nothing is known about the links: save no records, and no unknown values.
		data.Records = types.SetNull(types.StringType)
		if data.FolderLocation.IsUnknown() {
			data.FolderLocation = types.StringNull()
		}
		resp.Diagnostics.AddWarning("Could not re-read the folder after a failed create",
			fmt.Sprintf("The linked records of folder %s are unknown and were saved as empty: %s", data.Id.ValueString(), err))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, data)...)
}

// It creates the nsf directory command and the folder path used as NAME.
func buildCreateNewFolderCommand(data *NewFolderResourceModel) (command string) {
	name := data.Name.ValueString()

	// Build the folder path: if folder_location is set, "folder_location/name", otherwise "name".
	folderPath := folderutils.BuildFolderPath(name, data.FolderLocation.ValueString())
	parts := []string{CmdNsfMkdir, fmt.Sprintf(`"%s"`, folderutils.EscapeDoubleQuotesForCLI(folderPath))}

	command = strings.Join(parts, " ")
	return command
}
