package correlationrules_test

import (
	"fmt"
	"testing"

	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/stretchr/testify/require"
)

func TestCorrelationRuleNotificationValidation(t *testing.T) {
	server, err := providerserver.NewProtocol6WithError(provider.New("test")())()
	require.NoError(t, err)

	tests := []struct {
		name         string
		config       string
		wantWarning  bool
		errorDetails string
	}{
		{name: "omitted", wantWarning: true},
		{name: "empty", config: `,"notifications":[]`, wantWarning: true},
		{
			name:        "regular only",
			config:      `,"notifications":[{"type":"email","recipients":["oncall@example.com"]}]`,
			wantWarning: true,
		},
		{
			name:   "guardrail",
			config: `,"notifications":[{"type":"email","is_guardrail":true,"recipients":["oncall@example.com"]}]`,
		},
		{
			name:         "email missing recipients",
			config:       `,"notifications":[{"type":"email","is_guardrail":true}]`,
			errorDetails: "recipients is required when type is email",
		},
		{
			name:         "slack missing connector",
			config:       `,"notifications":[{"type":"slack","is_guardrail":true}]`,
			errorDetails: "at least one of plugin_id or config_id is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &tfprotov6.DynamicValue{JSON: []byte(fmt.Sprintf(`{
				"cid": "0123456789abcdef0123456789abcdef",
				"name": "Example rule",
				"severity": "medium",
				"status": "inactive",
				"search": {"filter": "#repo=dataset", "lookback": "1h0m", "trigger_mode": "verbose"},
				"schedule": {"interval": "1h0m", "start_on": "2030-01-01T00:00:00Z"}%s
			}`, tt.config))}
			resp, err := server.ValidateResourceConfig(t.Context(), &tfprotov6.ValidateResourceConfigRequest{
				TypeName: "crowdstrike_correlation_rule",
				Config:   config,
			})
			require.NoError(t, err)

			var errors []string
			var hasGuardrailWarning bool
			for _, diagnostic := range resp.Diagnostics {
				switch diagnostic.Severity {
				case tfprotov6.DiagnosticSeverityError:
					errors = append(errors, diagnostic.Summary+": "+diagnostic.Detail)
				case tfprotov6.DiagnosticSeverityWarning:
					hasGuardrailWarning = hasGuardrailWarning || diagnostic.Summary == "Missing guardrail notification"
				}
			}
			if tt.errorDetails == "" {
				require.Empty(t, errors)
			} else {
				require.Len(t, errors, 1)
				require.Contains(t, errors[0], tt.errorDetails)
			}
			require.Equal(t, tt.wantWarning, hasGuardrailWarning, "guardrail warning")
		})
	}
}
