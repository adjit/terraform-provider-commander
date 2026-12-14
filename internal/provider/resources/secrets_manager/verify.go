// Copyright Keeper Security, Inc. 2026
// SPDX-License-Identifier: MPL-2.0

package secretsmanager

import (
	"context"
	"fmt"
	"strings"

	"github.com/Keeper-Security/terraform-provider-commander/internal/provider/api"
)

// verifyAddedShares reads the application once with app get and checks that
// every secret in added is listed.
//
// Commander answers success to a `share add` for a secret that is not in its
// cache: it only logs a warning ("Could not resolve secret ... Run sync-down
// and try again."), which Service Mode does not turn into an error, so without
// this check the provider would record a share that does not exist.
func verifyAddedShares(ctx context.Context, apiManager *api.ApiManager, appUID string, added []ShareEntryModel) error {
	if len(added) == 0 {
		return nil
	}
	info, err := readApp(ctx, apiManager, appUID)
	if err != nil {
		return fmt.Errorf("share check: %w", err)
	}
	actual := sharesOf(info)
	var missing []string
	for _, s := range added {
		if _, ok := actual[s.Secret.ValueString()]; !ok {
			missing = append(missing, s.Secret.ValueString())
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("Secrets Manager application %s does not list the secret(s) %s after they were added "+
			"(read back with app get). Commander answers success to a share add for a secret that is not in its "+
			"cache, so the secret was probably not shared: run sync-down and apply again. "+
			"app get may not list every kind of share, for example a nested-share folder",
			appUID, strings.Join(missing, ", "))
	}
	return nil
}
