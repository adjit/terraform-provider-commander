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
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// Commands the delete guard reads with. All only read the local cache;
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

// shortcutNoneSentence is the whole answer of `nsf-shortcut list` when
// Commander has no record in two or more folders. Commander 18.1.12,
// keepercommander/commands/nested_share_folder/record_commands.py,
// NestedShareRecordShortcutListCommand.execute:
//
//	if not to_show:
//	    logging.info('No Nested Share Folder shortcut records found')
//	    return
//
// With --format json Service Mode cannot parse that sentence and answers
// 400 "Invalid JSON response" (service/util/parse_keeper_response.py,
// _parse_json_format_command), the same answer as for any other output that
// is not JSON, so that error proves nothing. Without --format the sentence
// comes back as the message of a success
// (_parse_logging_based_command), which can be matched exactly.
const shortcutNoneSentence = "No Nested Share Folder shortcut records found"

// invalidJSONAnswer is the error text Service Mode gives for --format json
// output that is not JSON (see shortcutNoneSentence).
const invalidJSONAnswer = "bad request (400): Invalid JSON response"

// ErrCannotVerifyLocations means it could not be proven, for every record of
// the folder, whether Commander also has it in another folder. It never means
// "in no other folder".
var ErrCannotVerifyLocations = errors.New("cannot verify which of its records are also in another folder")

// readShortcuts returns {record UID: folder UIDs} for every record Commander
// has in two or more folders, the vault root included, from one unfiltered
// `nsf-shortcut list --format json` (Commander 18.1.12,
// NestedShareRecordShortcutCommand.get_record_shortcuts: every record of
// nested_share_folder_records whose real folders, root included, number two
// or more; dump_report_data rows with record_uid and folders[].folder_uid).
// Unfiltered, so no folder name or UID resolution can narrow it.
//
// The only answer other than that JSON list taken as "no such record" is the
// exact shortcutNoneSentence, read with a second, plain `nsf-shortcut list`
// after the JSON form failed with exactly invalidJSONAnswer. Every other
// answer (an error, a timeout, a malformed row, any other text) is
// ErrCannotVerifyLocations.
func readShortcuts(ctx context.Context, apiManager *api.ApiManager) (map[string]map[string]bool, error) {
	run := func(cmd string) (*api.RequestResultResponse, error) {
		return apiManager.ExecuteCommand(ctx, cmd, ErrOpGet)
	}

	resp, err := run(fmt.Sprintf("%s list %s", CmdNsfShortcut, utils.FlagFormatJSON))
	if err != nil {
		if !strings.Contains(err.Error(), invalidJSONAnswer) {
			return nil, fmt.Errorf("%w: %s failed: %v", ErrCannotVerifyLocations, CmdNsfShortcut, err)
		}
		plain, perr := run(CmdNsfShortcut + " list")
		if perr != nil {
			return nil, fmt.Errorf("%w: %s gave no JSON and the plain listing failed: %v", ErrCannotVerifyLocations, CmdNsfShortcut, perr)
		}
		if plain == nil || plain.Data != nil || strings.TrimSpace(plain.Message.String()) != shortcutNoneSentence {
			return nil, fmt.Errorf("%w: %s gave no JSON and its plain answer is not Commander's \"no shortcut records\" sentence", ErrCannotVerifyLocations, CmdNsfShortcut)
		}
		return map[string]map[string]bool{}, nil
	}
	if resp == nil || resp.Data == nil {
		return nil, fmt.Errorf("%w: %s gave no list", ErrCannotVerifyLocations, CmdNsfShortcut)
	}
	var rows []struct {
		RecordUID string `json:"record_uid"`
		Folders   []struct {
			FolderUID string `json:"folder_uid"`
		} `json:"folders"`
	}
	if err := utils.UnmarshalApiResponse(resp.Data, &rows); err != nil {
		return nil, fmt.Errorf("%w: %s answer is not a list of records: %v", ErrCannotVerifyLocations, CmdNsfShortcut, err)
	}
	out := make(map[string]map[string]bool, len(rows))
	for i, row := range rows {
		if row.RecordUID == "" {
			return nil, fmt.Errorf("%w: %s row %d has no record_uid", ErrCannotVerifyLocations, CmdNsfShortcut, i)
		}
		if _, dup := out[row.RecordUID]; dup {
			return nil, fmt.Errorf("%w: %s lists record %s twice", ErrCannotVerifyLocations, CmdNsfShortcut, row.RecordUID)
		}
		locs := map[string]bool{}
		for _, f := range row.Folders {
			if f.FolderUID == "" {
				return nil, fmt.Errorf("%w: %s row for record %s has a folder without folder_uid", ErrCannotVerifyLocations, CmdNsfShortcut, row.RecordUID)
			}
			locs[f.FolderUID] = true
		}
		if len(locs) < 2 {
			return nil, fmt.Errorf("%w: %s row for record %s lists fewer than two folders", ErrCannotVerifyLocations, CmdNsfShortcut, row.RecordUID)
		}
		out[row.RecordUID] = locs
	}
	return out, nil
}

// classifyRecords splits the folder's records into links (also in another
// folder or the root: listed by readShortcuts with this folder among their
// folders) and the folder's own records (not listed: Commander has them in
// one real folder, this one). A record listed without this folder
// contradicts the folder read and is ErrCannotVerifyLocations.
func classifyRecords(folderUID string, records []string, shortcuts map[string]map[string]bool) (links, own []string, err error) {
	for _, r := range records {
		locs, listed := shortcuts[r]
		if !listed {
			own = append(own, r)
			continue
		}
		if !locs[folderUID] {
			return nil, nil, fmt.Errorf("%w: record %s is listed in other folders but not in this one", ErrCannotVerifyLocations, r)
		}
		links = append(links, r)
	}
	return links, own, nil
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
// record that is also in another folder. `nsf-rmdir` moves the folder and
// everything in it to the trash, records linked here from another folder
// included, and Commander 18.1.12 has no operation that keeps
// them (only folder-trash and delete-permanent). The folder's own records,
// the ones in no other folder, go to the trash with it, as with the stock
// provider. So:
//
//  1. sync-down -f, then read the records (nsf-get) and subfolders
//     (nsf-list). A folder that is already gone is success.
//  2. Refuse if there are subfolders. Otherwise sort every record, with one
//     unfiltered `nsf-shortcut list` (readShortcuts), into links (also in
//     another folder or the root) and the folder's own records. Anything
//     that cannot be proven either way refuses before any change.
//  3. Unlink the links (nsf-rm --operation unlink), in sorted order. The
//     folder's own records are left where they are.
//     REMOVE_ERROR_ACCESS_DENIED (also Keeper's answer for a record that is
//     not linked any more) is left to step 4 to judge.
//  4. sync-down -f again, read again and sort again: rmdir is sent only when
//     the folder has no subfolders and every record left is one step 2
//     found to be the folder's own and that is still in no other folder.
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

	var links []string
	own := map[string]bool{}
	if len(before.Records) > 0 {
		shortcuts, err := readShortcuts(ctx, apiManager)
		if err != nil {
			return notDeleted("could not confirm which of its records are also in another folder (Service Mode must allow "+
				CmdNsfShortcut+"): "+err.Error(), before, true, 0)
		}
		var ownList []string
		links, ownList, err = classifyRecords(folderUID, before.Records, shortcuts)
		if err != nil {
			return notDeleted(err.Error(), before, true, 0)
		}
		for _, r := range ownList {
			own[r] = true
		}
	}

	done := 0
	for _, record := range links { // sorted by ReadFolderContents
		// REMOVE_ERROR_ACCESS_DENIED is judged by the verification below.
		if err := unlink(record); err != nil && !isRemoveAccessDenied(err) {
			after, known := readAfter(ctx, apiManager, folderUID)
			return notDeleted("unlinking its records that are also in another folder failed: "+err.Error(), after, known, done)
		}
		done++
	}

	if err := utils.SyncDown(ctx, apiManager); err != nil {
		return notDeleted("the vault could not be synced to verify the folder: "+err.Error(), FolderContents{}, false, len(links))
	}
	after, err := ReadFolderContents(ctx, apiManager, folderUID)
	if errors.Is(err, ErrNestedSharedFolderNotFound) {
		return nil
	}
	if err != nil {
		return notDeleted(err.Error(), FolderContents{}, false, len(links))
	}
	remaining := map[string]bool{}
	var unexpected []string
	for _, r := range after.Records {
		remaining[r] = true
		if !own[r] {
			unexpected = append(unexpected, r)
		}
	}
	unlinked := 0
	for _, r := range links {
		if !remaining[r] {
			unlinked++
		}
	}
	if len(after.Subfolders) > 0 {
		return notDeleted("it has subfolders; delete or move them first", after, true, unlinked)
	}
	if len(unexpected) > 0 {
		return notDeleted(fmt.Sprintf(
			"after unlinking, it still holds %d record(s)%s that are also in another folder or were not checked",
			len(unexpected), uidList(unexpected)), after, true, unlinked)
	}
	if len(after.Records) > 0 {
		// Sort again after this sync: a record of the folder's own that was
		// linked into another folder meanwhile must not go to the trash.
		shortcuts, err := readShortcuts(ctx, apiManager)
		if err != nil {
			return notDeleted("could not confirm again that its remaining records are in no other folder (Service Mode must allow "+
				CmdNsfShortcut+"): "+err.Error(), after, true, unlinked)
		}
		nowLinked, _, err := classifyRecords(folderUID, after.Records, shortcuts)
		if err != nil {
			return notDeleted(err.Error(), after, true, unlinked)
		}
		if len(nowLinked) > 0 {
			return notDeleted(fmt.Sprintf(
				"%d record(s)%s are now also in another folder", len(nowLinked), uidList(nowLinked)), after, true, unlinked)
		}
		tflog.Info(ctx, "deleting the folder together with its own records (records in no other folder)", map[string]interface{}{
			"folder_uid":   folderUID,
			"record_count": len(after.Records),
			"record_uids":  strings.Join(after.Records, ","),
		})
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
