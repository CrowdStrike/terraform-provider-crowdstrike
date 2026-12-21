package fim

import (
	"context"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/filevantage"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/tferrors"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/stretchr/testify/assert"
)

// stubTransport returns a fixed result and error for every operation, so the
// generated gofalcon client can be exercised without sending any request.
type stubTransport struct {
	result any
	err    error
}

func (s *stubTransport) Submit(_ *runtime.ClientOperation) (any, error) {
	return s.result, s.err
}

func TestSyncAttachmentGroups(t *testing.T) {
	t.Parallel()

	stateGroups := types.SetValueMust(types.StringType, []attr.Value{types.StringValue("group-id")})

	syncs := []struct {
		name string
		ok   any
		sync func(context.Context, *client.CrowdStrikeAPISpecification) diag.Diagnostics
	}{
		{
			name: "host groups",
			ok:   &filevantage.UpdatePolicyHostGroupsOK{Payload: &models.PoliciesResponse{}},
			sync: func(ctx context.Context, c *client.CrowdStrikeAPISpecification) diag.Diagnostics {
				return syncAttachmentHostGroups(ctx, c, basetypes.SetValue{}, stateGroups, "policy-id")
			},
		},
		{
			name: "rule groups",
			ok:   &filevantage.UpdatePolicyRuleGroupsOK{Payload: &models.PoliciesResponse{}},
			sync: func(ctx context.Context, c *client.CrowdStrikeAPISpecification) diag.Diagnostics {
				return syncAttachmentRuleGroups(ctx, c, basetypes.SetValue{}, stateGroups, "policy-id")
			},
		},
	}

	tests := []struct {
		name         string
		err          error
		wantErrors   int
		wantNotFound bool
		wantInDetail string
	}{
		{
			// gofalcon has no typed 404 for these endpoints, so a missing policy
			// comes back as an untyped runtime.APIError.
			name:         "policy not found",
			err:          runtime.NewAPIError("update policy groups", "{}", 404),
			wantErrors:   1,
			wantNotFound: true,
			wantInDetail: "from FileVantage policy (policy-id)",
		},
		{
			name:         "forbidden",
			err:          runtime.NewAPIError("update policy groups", "{}", 403),
			wantErrors:   1,
			wantInDetail: "Falcon FileVantage",
		},
		{
			name: "remove succeeds",
		},
	}

	for _, s := range syncs {
		for _, tt := range tests {
			t.Run(s.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()

				var result any
				if tt.err == nil {
					result = s.ok
				}

				c := client.New(&stubTransport{result: result, err: tt.err}, strfmt.Default)
				diags := s.sync(context.Background(), c)

				assert.Equal(t, tt.wantErrors, diags.ErrorsCount())
				assert.Equal(t, tt.wantNotFound, tferrors.HasNotFoundError(diags))
				if tt.wantInDetail != "" {
					assert.Contains(t, diags.Errors()[0].Detail(), tt.wantInDetail)
				}
			})
		}
	}
}
