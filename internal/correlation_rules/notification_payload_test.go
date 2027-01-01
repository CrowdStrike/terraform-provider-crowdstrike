package correlationrules

import (
	"encoding/json"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stretchr/testify/require"
)

func TestCorrelationRuleEmptyNotificationPayloads(t *testing.T) {
	elemType := types.ObjectType{AttrTypes: NotificationModel{}.AttributeTypes()}
	tests := []struct {
		name  string
		value types.Set
	}{
		{name: "omitted", value: types.SetNull(elemType)},
		{name: "empty", value: types.SetValueMust(elemType, nil)},
	}
	r := &correlationRuleResource{}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const customerID = "0123456789abcdef0123456789abcdef"
			regular, guardrail, diags := r.buildCreateNotifications(t.Context(), tt.value, customerID)
			require.False(t, diags.HasError(), "create: %v", diags)
			createBody, err := json.Marshal(models.CorrelationrulesapiRuleCreateRequestV1{
				Notifications:          regular,
				GuardrailNotifications: guardrail,
			})
			require.NoError(t, err)
			assertEmptyNotificationArrays(t, createBody)

			patchRegular, patchGuardrail, diags := r.buildPatchNotifications(t.Context(), tt.value, customerID)
			require.False(t, diags.HasError(), "patch: %v", diags)
			patchBody, err := json.Marshal(rulePatchRequest{
				Notifications:          patchRegular,
				GuardrailNotifications: patchGuardrail,
			})
			require.NoError(t, err)
			assertEmptyNotificationArrays(t, patchBody)
		})
	}
}

func assertEmptyNotificationArrays(t *testing.T, body []byte) {
	t.Helper()

	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &fields))
	require.JSONEq(t, "[]", string(fields["notifications"]))
	require.JSONEq(t, "[]", string(fields["guardrail_notifications"]))
}
