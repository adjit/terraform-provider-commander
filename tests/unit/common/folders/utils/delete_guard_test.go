// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package utils_test

import (
	"strings"
	"testing"

	folderutils "github.com/Keeper-Security/terraform-provider-commander/internal/provider/common/folders/utils"
)

func TestClassicFolderDeleteCheck(t *testing.T) {
	if err := folderutils.ClassicFolderDeleteCheck("F1", nil, true); err != nil {
		t.Errorf("empty, listed: %v", err)
	}
	if err := folderutils.ClassicFolderDeleteCheck("F1", []string{}, true); err != nil {
		t.Errorf("empty list: %v", err)
	}
	err := folderutils.ClassicFolderDeleteCheck("F1", nil, false)
	if err == nil || !strings.Contains(err.Error(), "NOT deleted") || !strings.Contains(err.Error(), "no records list") {
		t.Errorf("records not listed must refuse, got %v", err)
	}
	err = folderutils.ClassicFolderDeleteCheck("F1", []string{"R1", "R2"}, true)
	if err == nil || !strings.Contains(err.Error(), "NOT deleted") || !strings.Contains(err.Error(), "2 record(s) [R1, R2]") {
		t.Errorf("records present must refuse with UIDs, got %v", err)
	}
}
