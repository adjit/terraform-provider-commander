// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"errors"
)

// ExecuteDeleteCommand runs a delete command (rm, nsf-rm, rmdir, nsf-rmdir,
// removing an application) like ExecuteCommand, and treats an answer that the
// object does not exist (ErrResourceNotFound: "not found", "cannot find",
// "cannot resolve") as success. That is what Terraform expects of a delete of
// something that is already gone, for instance because a parent folder was
// removed first or because an earlier attempt was applied but its result was
// lost. Any other error, an expired session or a throttle included, is returned
// unchanged.
func (a *ApiManager) ExecuteDeleteCommand(ctx context.Context, command string, errorSummary string, fileData ...interface{}) (*RequestResultResponse, error) {
	resp, err := a.ExecuteCommand(ctx, command, errorSummary, fileData...)
	if err != nil && errors.Is(err, ErrResourceNotFound) {
		return &RequestResultResponse{Status: "success"}, nil
	}
	return resp, err
}
