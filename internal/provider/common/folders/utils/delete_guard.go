// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package utils

import (
	"fmt"
	"strings"
)

// ClassicFolderDeleteCheck decides whether a classic folder may be removed
// with `rmdir`, from `get '<uid>' --format json` read after a sync.
// Classic `rmdir` (Commander 18.1.12, FolderRemoveCommand: pre_delete with
// delete_resolution "unlink") deletes records whose only location is the
// folder, so a folder that holds any record is refused; the records are not
// unlinked here (classic `rm` of the last link deletes the record).
// recordsListed is false when the answer had no records list where Commander
// always gives one; that is "cannot verify", never "empty".
func ClassicFolderDeleteCheck(folderUID string, records []string, recordsListed bool) error {
	if !recordsListed {
		return fmt.Errorf("folder %s was NOT deleted: Commander's answer has no records list, so it cannot be verified that the folder holds no records. The folder stays in Terraform state", folderUID)
	}
	if len(records) > 0 {
		shown := records
		more := ""
		if len(shown) > 20 {
			shown = shown[:20]
			more = fmt.Sprintf(", and %d more", len(records)-20)
		}
		return fmt.Errorf("folder %s was NOT deleted: it still holds %d record(s) [%s%s], and rmdir would delete records whose only location is this folder. Move or unlink them first (for a managed `records` set, set it to empty and apply), then destroy again. The folder stays in Terraform state",
			folderUID, len(records), strings.Join(shown, ", "), more)
	}
	return nil
}
