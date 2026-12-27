package cloudcompliance_test

import (
	"fmt"
	"testing"

	cloudcompliance "github.com/crowdstrike/terraform-provider-crowdstrike/internal/cloud_compliance"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stretchr/testify/require"
)

func TestCustomFrameworkControlRulesPlan(t *testing.T) {
	ctx := t.Context()
	var schemaResp resource.SchemaResponse
	cloudcompliance.NewCloudComplianceCustomFrameworkResource().Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	require.False(t, schemaResp.Diagnostics.HasError(), "schema: %v", schemaResp.Diagnostics)
	tfType := schemaResp.Schema.Type().TerraformType(ctx)

	server, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	require.NoError(t, err)

	rulesPath := tftypes.NewAttributePath().
		WithAttributeName("sections").WithElementKeyString("section").
		WithAttributeName("controls").WithElementKeyString("control").
		WithAttributeName("rules")
	rulesType := tftypes.Set{ElementType: tftypes.String}
	tests := []struct {
		name       string
		configured string
		want       []tftypes.Value
	}{
		{name: "omitted", want: []tftypes.Value{}},
		{name: "explicitly empty", configured: `,"rules":[]`, want: []tftypes.Value{}},
		{name: "assigned", configured: `,"rules":["rule-id"]`, want: []tftypes.Value{tftypes.NewValue(tftypes.String, "rule-id")}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &tfprotov6.DynamicValue{JSON: []byte(fmt.Sprintf(`{
				"name": "Example framework",
				"description": "Example framework description",
				"sections": {
					"section": {
						"name": "Section",
						"controls": {
							"control": {
								"name": "Control",
								"description": "Control description"%s
							}
						}
					}
				}
			}`, tt.configured))}
			resp, err := server.PlanResourceChange(t.Context(), &tfprotov6.PlanResourceChangeRequest{
				TypeName:         "crowdstrike_cloud_compliance_custom_framework",
				PriorState:       &tfprotov6.DynamicValue{JSON: []byte("null")},
				Config:           config,
				ProposedNewState: config,
			})
			require.NoError(t, err)
			for _, d := range resp.Diagnostics {
				require.NotEqual(t, tfprotov6.DiagnosticSeverityError, d.Severity, "plan: %s: %s", d.Summary, d.Detail)
			}
			require.NotNil(t, resp.PlannedState)
			planned, err := resp.PlannedState.Unmarshal(tfType)
			require.NoError(t, err)
			rules, remaining, err := tftypes.WalkAttributePath(planned, rulesPath)
			require.NoError(t, err)
			require.Empty(t, remaining.Steps())
			require.Equal(t, tftypes.NewValue(rulesType, tt.want), rules)
		})
	}
}
