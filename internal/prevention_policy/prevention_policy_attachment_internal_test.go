package preventionpolicy

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/prevention_policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/utils"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const invalidGroupID = "invalid"

// fakePolicyTransport keeps the groups of one prevention policy. Like the API,
// it attaches the valid groups of a request and leaves out the invalid ones.
type fakePolicyTransport struct {
	hostGroups []string
	ruleGroups []string
}

func (f *fakePolicyTransport) Submit(op *runtime.ClientOperation) (any, error) {
	switch params := op.Params.(type) {
	case *prevention_policies.GetPreventionPoliciesParams:
		return &prevention_policies.GetPreventionPoliciesOK{Payload: f.policy()}, nil
	case *prevention_policies.PerformPreventionPoliciesActionParams:
		groups := &f.hostGroups
		if params.ActionName == addRuleGroup.String() || params.ActionName == removeRuleGroup.String() {
			groups = &f.ruleGroups
		}
		add := params.ActionName == "add-host-group" || params.ActionName == addRuleGroup.String()
		for _, param := range params.Body.ActionParameters {
			*groups = slices.DeleteFunc(*groups, func(id string) bool { return id == *param.Value })
			if add && *param.Value != invalidGroupID {
				*groups = append(*groups, *param.Value)
			}
		}
		return &prevention_policies.PerformPreventionPoliciesActionOK{Payload: f.policy()}, nil
	}
	return nil, fmt.Errorf("unexpected operation %s", op.ID)
}

func (f *fakePolicyTransport) policy() *models.PreventionRespV1 {
	policy := &models.PreventionPolicyV1{ID: utils.Addr("policy-id")}
	for _, id := range f.hostGroups {
		policy.Groups = append(policy.Groups, &models.HostGroupsHostGroupV1{ID: utils.Addr(id)})
	}
	for _, id := range f.ruleGroups {
		policy.IoaRuleGroups = append(policy.IoaRuleGroups, &models.IoaRuleGroupsRuleGroupV1{ID: utils.Addr(id)})
	}
	return &models.PreventionRespV1{Resources: []*models.PreventionPolicyV1{policy}}
}

func stringSet(ids ...string) types.Set {
	if len(ids) == 0 {
		return types.SetNull(types.StringType)
	}
	values := make([]attr.Value, 0, len(ids))
	for _, id := range ids {
		values = append(values, types.StringValue(id))
	}
	return types.SetValueMust(types.StringType, values)
}

func TestPreventionPolicyAttachment_failedCreateSavesAttachedGroups(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		exclusive      bool
		hostGroups     types.Set
		ruleGroups     types.Set
		wantHostGroups types.Set
		wantRuleGroups types.Set
		wantInDetail   string
		wantAfter      []string
	}{
		{
			name:           "invalid host group",
			hostGroups:     stringSet("hg-1", invalidGroupID),
			ruleGroups:     stringSet("rg-1"),
			wantHostGroups: stringSet("hg-1"),
			wantRuleGroups: stringSet(),
			wantInDetail:   "Error adding host groups (invalid)",
			wantAfter:      []string{"hg-other"},
		},
		{
			name:           "invalid rule group",
			hostGroups:     stringSet("hg-1"),
			ruleGroups:     stringSet("rg-1", invalidGroupID),
			wantHostGroups: stringSet("hg-1"),
			wantRuleGroups: stringSet("rg-1"),
			wantInDetail:   "Error adding rule groups (invalid)",
			wantAfter:      []string{"hg-other"},
		},
		{
			name:           "exclusive with invalid rule group",
			exclusive:      true,
			hostGroups:     stringSet("hg-1"),
			ruleGroups:     stringSet("rg-1", invalidGroupID),
			wantHostGroups: stringSet("hg-1"),
			wantRuleGroups: stringSet("rg-1"),
			wantInDetail:   "Error adding rule groups (invalid)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			api := &fakePolicyTransport{hostGroups: []string{"hg-other"}}
			r := &preventionPolicyAttachmentResource{client: client.New(api, strfmt.Default)}

			var schemaResp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
			empty := tftypes.NewValue(schemaResp.Schema.Type().TerraformType(ctx), nil)

			plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: empty}
			require.Empty(t, plan.Set(ctx, &preventionPolicyAttachmentResourceModel{
				ID:          types.StringValue("policy-id"),
				LastUpdated: types.StringUnknown(),
				HostGroups:  tt.hostGroups,
				RuleGroups:  tt.ruleGroups,
				Exclusive:   types.BoolValue(tt.exclusive),
			}))

			createResp := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: empty}}
			r.Create(ctx, resource.CreateRequest{Plan: plan}, &createResp)
			assertDiags(t, createResp.Diagnostics, 1, false, []string{tt.wantInDetail})
			require.False(t, createResp.State.Raw.IsNull(), "state was not saved")

			var state preventionPolicyAttachmentResourceModel
			require.Empty(t, createResp.State.Get(ctx, &state))
			assert.Equal(t, "policy-id", state.ID.ValueString())
			assert.Equal(t, tt.wantHostGroups, state.HostGroups)
			assert.Equal(t, tt.wantRuleGroups, state.RuleGroups)

			deleteResp := resource.DeleteResponse{State: createResp.State}
			r.Delete(ctx, resource.DeleteRequest{State: createResp.State}, &deleteResp)
			require.Empty(t, deleteResp.Diagnostics)
			assert.ElementsMatch(t, tt.wantAfter, api.hostGroups)
			assert.Empty(t, api.ruleGroups)
		})
	}
}
