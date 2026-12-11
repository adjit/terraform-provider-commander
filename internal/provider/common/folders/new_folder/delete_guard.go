// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package new_folder

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
	folderutils "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/utils"
	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/utils"
)

// Commands the delete guard reads with. Both only read the local cache;
// Service Mode must allow them (its command list), or every folder delete is
// refused.
const (
	CmdNsfList     = "nsf-list"
	CmdNsfShortcut = "nsf-shortcut"
)

// Keys of `nsf-list --folders --format json` rows (Commander 18.1.12,
// NestedShareFolderListCommand: raw headers are the JSON keys; empty values
// are left out).
const (
	nsfListKeyUID    = "UID"
	nsfListKeyParent = "Parent/Folder"
)

// ErrCannotVerifyFolder means Commander's answer did not show the folder's
// contents (no records list, an unparsable body, the folder missing from the
// list). It never means "empty".
var ErrCannotVerifyFolder = errors.New("cannot verify the folder's contents")

// FolderContents is what a folder holds, read from Commander after a sync.
type FolderContents struct {
	Records    []string // record UIDs linked into the folder
	Subfolders []string // UIDs of folders whose parent is this folder
}

// Empty reports whether the folder holds no records and no subfolders.
func (c FolderContents) Empty() bool { return len(c.Records) == 0 && len(c.Subfolders) == 0 }

// ReadFolderRecordsStrict reads the record UIDs linked into the folder with
// nsf-get. Unlike MapResponseToModel it does not read a missing `records`
// key as empty: nsf-get leaves the key out when collecting the records threw
// (display_commands.py, NestedShareGetCommand._folder_json), so that is
// ErrCannotVerifyFolder. Only Commander's own not-found answer gives
// ErrNestedSharedFolderNotFound; an empty answer is ErrCannotVerifyFolder
// (FetchNsfFolderByNameOrId reads that as not found).
func ReadFolderRecordsStrict(ctx context.Context, apiManager *api.ApiManager, folderUID string) ([]string, error) {
	if folderUID == "" {
		return nil, fmt.Errorf("folder id is empty")
	}
	resp, err := apiManager.ExecuteCommand(ctx, BuildNewFolderGetCommand(folderUID), ErrOpGet)
	if err != nil {
		if errors.Is(err, api.ErrResourceNotFound) {
			return nil, fmt.Errorf("%w: %v", ErrNestedSharedFolderNotFound, err)
		}
		return nil, err
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("%w: nsf-get for folder %s gave no data", ErrCannotVerifyFolder, folderUID)
	}
	out, err := ParseNewFolderGetResponse(resp.Data)
	if err != nil || out == nil {
		return nil, fmt.Errorf("%w: nsf-get for folder %s could not be parsed: %v", ErrCannotVerifyFolder, folderUID, err)
	}
	if out.FolderUID != folderUID {
		return nil, fmt.Errorf("%w: nsf-get answered for folder %q, not %q", ErrCannotVerifyFolder, out.FolderUID, folderUID)
	}
	if out.Records == nil {
		return nil, fmt.Errorf("%w: nsf-get for folder %s has no records list", ErrCannotVerifyFolder, folderUID)
	}
	uids := make([]string, 0, len(out.Records))
	for i, r := range out.Records {
		if r.RecordUID == "" {
			return nil, fmt.Errorf("%w: nsf-get for folder %s has a record entry (%d) without record_uid", ErrCannotVerifyFolder, folderUID, i)
		}
		uids = append(uids, r.RecordUID)
	}
	return uids, nil
}

// ReadSubfolders lists the folders whose parent is folderUID, from
// `nsf-list --folders --format json`. The folder itself must be in the list;
// if it is not, or the answer is not a list of rows with a UID, the result
// is ErrCannotVerifyFolder.
func ReadSubfolders(ctx context.Context, apiManager *api.ApiManager, folderUID string) ([]string, error) {
	cmd := fmt.Sprintf("%s --folders %s", CmdNsfList, utils.FlagFormatJSON)
	resp, err := apiManager.ExecuteCommand(ctx, cmd, ErrOpGet)
	if err != nil {
		return nil, fmt.Errorf("%w: %s failed: %v", ErrCannotVerifyFolder, CmdNsfList, err)
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("%w: %s gave no folder list", ErrCannotVerifyFolder, CmdNsfList)
	}
	var rows []map[string]any
	if err := utils.UnmarshalApiResponse(resp.Data, &rows); err != nil {
		return nil, fmt.Errorf("%w: %s answer is not a folder list: %v", ErrCannotVerifyFolder, CmdNsfList, err)
	}
	seenSelf := false
	var children []string
	for i, row := range rows {
		uid, _ := row[nsfListKeyUID].(string)
		if uid == "" {
			return nil, fmt.Errorf("%w: %s row %d has no %s", ErrCannotVerifyFolder, CmdNsfList, i, nsfListKeyUID)
		}
		if uid == folderUID {
			seenSelf = true
			continue
		}
		if parent, _ := row[nsfListKeyParent].(string); parent == folderUID {
			children = append(children, uid)
		}
	}
	if !seenSelf {
		return nil, fmt.Errorf("%w: folder %s is not in the %s answer", ErrCannotVerifyFolder, folderUID, CmdNsfList)
	}
	sort.Strings(children)
	return children, nil
}

// ReadFolderContents reads records (nsf-get) and subfolders (nsf-list).
func ReadFolderContents(ctx context.Context, apiManager *api.ApiManager, folderUID string) (FolderContents, error) {
	records, err := ReadFolderRecordsStrict(ctx, apiManager, folderUID)
	if err != nil {
		return FolderContents{}, err
	}
	subfolders, err := ReadSubfolders(ctx, apiManager, folderUID)
	if err != nil {
		return FolderContents{}, err
	}
	sort.Strings(records)
	return FolderContents{Records: records, Subfolders: subfolders}, nil
}

// recordsElsewhere returns the records of folderUID that Commander also has
// in another folder or at the vault root, from
// `nsf-shortcut list '<folder>' --format json` (Commander 18.1.12,
// NestedShareRecordShortcutCommand.get_record_shortcuts: records in two or
// more real folders, root included). Commander prints a plain sentence, not
// JSON, when there are none; that and any other answer that is not the list
// give an empty result, so no record counts as being elsewhere.
func recordsElsewhere(ctx context.Context, apiManager *api.ApiManager, folderUID string) (map[string]bool, error) {
	cmd := fmt.Sprintf("%s list '%s' %s", CmdNsfShortcut, folderUID, utils.FlagFormatJSON)
	resp, err := apiManager.ExecuteCommand(ctx, cmd, ErrOpGet)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	if resp == nil || resp.Data == nil {
		return out, nil
	}
	var rows []struct {
		RecordUID string `json:"record_uid"`
		Folders   []struct {
			FolderUID string `json:"folder_uid"`
		} `json:"folders"`
	}
	if err := utils.UnmarshalApiResponse(resp.Data, &rows); err != nil {
		return out, nil
	}
	for _, row := range rows {
		for _, f := range row.Folders {
			if f.FolderUID != "" && f.FolderUID != folderUID {
				out[row.RecordUID] = true
			}
		}
	}
	return out, nil
}

// isRemoveAccessDenied reports Keeper's REMOVE_ERROR_ACCESS_DENIED answer to
// nsf-rm, which it also gives for a record that is no longer linked.
func isRemoveAccessDenied(err error) bool {
	return err != nil && strings.Contains(strings.ToUpper(err.Error()), "REMOVE_ERROR_ACCESS_DENIED")
}

// FolderNotDeletedError says the guard refused to delete the folder.
type FolderNotDeletedError struct {
	FolderUID string
	Reason    string
	// Contents is what the folder holds, when it could be read (Known).
	Contents FolderContents
	Known    bool
	Unlinked int // records unlinked before the guard stopped
}

func (e *FolderNotDeletedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "folder %s was NOT deleted: %s", e.FolderUID, e.Reason)
	if e.Known {
		fmt.Fprintf(&b, ". It still holds %d record(s)%s and %d subfolder(s)%s",
			len(e.Contents.Records), uidList(e.Contents.Records),
			len(e.Contents.Subfolders), uidList(e.Contents.Subfolders))
	}
	if e.Unlinked > 0 {
		fmt.Fprintf(&b, ". %d record(s) were unlinked from it first; the records themselves were not deleted", e.Unlinked)
	}
	b.WriteString(". The folder stays in Terraform state; fix the cause and apply again")
	return b.String()
}

func uidList(uids []string) string {
	if len(uids) == 0 {
		return ""
	}
	const max = 20
	shown := uids
	more := ""
	if len(shown) > max {
		shown = shown[:max]
		more = fmt.Sprintf(", and %d more", len(uids)-max)
	}
	return " [" + strings.Join(shown, ", ") + more + "]"
}

// GuardedDeleteFolder deletes a Nested Share Folder without deleting any
// record. `nsf-rmdir` moves the folder and everything in it to the trash,
// records that are only linked there included, and Commander 18.1.12 has no
// operation that keeps them (only folder-trash and delete-permanent). So:
//
//  1. sync-down -f, then read the records (nsf-get) and subfolders
//     (nsf-list). A folder that is already gone is success.
//  2. Refuse if there are subfolders, or a record that Commander does not
//     also have in another folder or at the root (unlinking its last
//     location might delete it, and rmdir would trash it).
//  3. Unlink every record (nsf-rm --operation unlink), in sorted order.
//     REMOVE_ERROR_ACCESS_DENIED (also Keeper's answer for a record that is
//     not linked any more) is left to step 4 to judge.
//  4. sync-down -f again and read again; only a folder verified to hold no
//     records and no subfolders is deleted with rmdir.
//
// Anything else returns a *FolderNotDeletedError (or the read error) and
// rmdir is not sent. There is no setting to turn this off.
func GuardedDeleteFolder(ctx context.Context, apiManager *api.ApiManager, folderUID string, unlink folderutils.UnlinkRecordFromFolderFn, rmdir func() error) error {
	if folderUID == "" {
		return fmt.Errorf("folder id is empty")
	}
	notDeleted := func(reason string, c FolderContents, known bool, unlinked int) error {
		return &FolderNotDeletedError{FolderUID: folderUID, Reason: reason, Contents: c, Known: known, Unlinked: unlinked}
	}

	if err := utils.SyncDown(ctx, apiManager); err != nil {
		return notDeleted("the vault could not be synced before checking the folder: "+err.Error(), FolderContents{}, false, 0)
	}
	before, err := ReadFolderContents(ctx, apiManager, folderUID)
	if errors.Is(err, ErrNestedSharedFolderNotFound) {
		return nil // already gone, after a sync that ran
	}
	if err != nil {
		return notDeleted(err.Error(), FolderContents{}, false, 0)
	}
	if len(before.Subfolders) > 0 {
		return notDeleted("it has subfolders; delete or move them first", before, true, 0)
	}

	if len(before.Records) > 0 {
		elsewhere, err := recordsElsewhere(ctx, apiManager, folderUID)
		if err != nil {
			return notDeleted("could not confirm that its records are also in another folder ("+
				CmdNsfShortcut+" failed; Commander answers with plain text, an error here, when no record of the folder is in a second folder, and Service Mode must allow "+
				CmdNsfShortcut+"): "+err.Error(), before, true, 0)
		}
		var onlyHere []string
		for _, r := range before.Records {
			if !elsewhere[r] {
				onlyHere = append(onlyHere, r)
			}
		}
		if len(onlyHere) > 0 {
			return notDeleted(fmt.Sprintf(
				"%d record(s)%s are not shown in any other folder, so unlinking or deleting the folder could delete them; move them to another folder first",
				len(onlyHere), uidList(onlyHere)), before, true, 0)
		}

		done := 0
		for _, record := range before.Records { // sorted by ReadFolderContents
			if err := unlink(record); err != nil && !isRemoveAccessDenied(err) {
				after, known := readAfter(ctx, apiManager, folderUID)
				return notDeleted("unlinking its records failed: "+err.Error(), after, known, done)
			}
			done++
		}
	}

	if err := utils.SyncDown(ctx, apiManager); err != nil {
		return notDeleted("the vault could not be synced to verify the folder is empty: "+err.Error(), FolderContents{}, false, len(before.Records))
	}
	after, err := ReadFolderContents(ctx, apiManager, folderUID)
	if errors.Is(err, ErrNestedSharedFolderNotFound) {
		return nil
	}
	if err != nil {
		return notDeleted(err.Error(), FolderContents{}, false, len(before.Records))
	}
	if !after.Empty() {
		return notDeleted("it is not empty after unlinking", after, true, len(before.Records)-len(after.Records))
	}
	return rmdir()
}

// readAfter re-reads the folder for an error message; best effort.
func readAfter(ctx context.Context, apiManager *api.ApiManager, folderUID string) (FolderContents, bool) {
	if err := utils.SyncDown(ctx, apiManager); err != nil {
		return FolderContents{}, false
	}
	c, err := ReadFolderContents(ctx, apiManager, folderUID)
	if err != nil {
		return FolderContents{}, false
	}
	return c, true
}
