package contentupdatepolicy

import (
	"context"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/content_update_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	hostgroups "github.com/crowdstrike/terraform-provider-crowdstrike/internal/host_groups"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/tferrors"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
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

func TestUpdateHostGroups(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		result       any
		err          error
		wantErrors   int
		wantNotFound bool
		wantInDetail string
	}{
		{
			name:         "policy not found",
			err:          &content_update_policies.PerformContentUpdatePoliciesActionNotFound{},
			wantErrors:   1,
			wantNotFound: true,
			wantInDetail: "Error removing host groups (hg-id) to content update policy (policy-id)",
		},
		{
			name:         "forbidden",
			err:          &content_update_policies.PerformContentUpdatePoliciesActionForbidden{},
			wantErrors:   1,
			wantInDetail: "Content Update Policy",
		},
		{
			name: "remove succeeds",
			result: &content_update_policies.PerformContentUpdatePoliciesActionOK{
				Payload: &models.ContentUpdateRespV1{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			c := client.New(&stubTransport{result: tt.result, err: tt.err}, strfmt.Default)
			diags := updateHostGroups(context.Background(), c, hostgroups.RemoveHostGroup, []string{"hg-id"}, "policy-id")

			assert.Equal(t, tt.wantErrors, diags.ErrorsCount())
			assert.Equal(t, tt.wantNotFound, tferrors.HasNotFoundError(diags))
			if tt.wantInDetail != "" {
				assert.Contains(t, diags.Errors()[0].Detail(), tt.wantInDetail)
			}
		})
	}
}
