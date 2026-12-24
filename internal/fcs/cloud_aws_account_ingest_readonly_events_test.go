package fcs_test

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/acctest"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/fcs"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkacctest "github.com/hashicorp/terraform-plugin-testing/helper/acctest"
)

func TestNewSettingsConfig_IngestReadOnlyEvents(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	tests := []struct {
		name     string
		settings any
		want     types.Bool
	}{
		{name: "true", settings: map[string]any{"log.ingestion.readonly.events": "true"}, want: types.BoolValue(true)},
		{name: "false", settings: map[string]any{"log.ingestion.readonly.events": "false"}, want: types.BoolValue(false)},
		{name: "absent reads as false", settings: map[string]any{"log.ingestion.method": "eventbridge"}, want: types.BoolValue(false)},
		{name: "invalid reads as false", settings: map[string]any{"log.ingestion.readonly.events": "yes"}, want: types.BoolValue(false)},
		{name: "nil settings read as false", settings: nil, want: types.BoolValue(false)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var diags diag.Diagnostics
			config := fcs.NewSettingsConfig(ctx, tt.settings, &diags)
			require.False(t, diags.HasError(), "unexpected error: %v", diags.Errors())

			assert.Equal(t, tt.want, config.IngestReadOnlyEvents)
		})
	}
}

func TestWrapCloudAWSAccount_IngestReadOnlyEvents(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name     string
		settings map[string]any
		want     types.Bool
	}{
		{name: "stored true", settings: map[string]any{"log.ingestion.readonly.events": "true"}, want: types.BoolValue(true)},
		{name: "no setting", settings: map[string]any{}, want: types.BoolValue(false)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			model := fcs.CloudAWSAccountModel{
				RealtimeVisibility: &fcs.RealtimeVisibilityOptions{IngestReadOnlyEvents: types.BoolUnknown()},
			}
			account := &models.DomainCloudAWSAccountV1{
				AccountID:        "123456789012",
				AccountType:      "commercial",
				ResourceMetadata: &models.DomainAWSAccountResourceMetadata{},
				Settings:         tt.settings,
			}

			diags := fcs.WrapCloudAWSAccount(&model, ctx, account)
			require.False(t, diags.HasError(), "unexpected diagnostics: %v", diags)

			assert.Equal(t, tt.want, model.RealtimeVisibility.IngestReadOnlyEvents)
		})
	}
}

func TestIngestReadOnlyEventsRequest(t *testing.T) {
	tests := []struct {
		name string
		rtv  *fcs.RealtimeVisibilityOptions
		want *bool
	}{
		{name: "no realtime visibility sends nothing", rtv: nil, want: nil},
		{name: "true is sent", rtv: &fcs.RealtimeVisibilityOptions{IngestReadOnlyEvents: types.BoolValue(true)}, want: new(true)},
		{name: "false is sent to opt out", rtv: &fcs.RealtimeVisibilityOptions{IngestReadOnlyEvents: types.BoolValue(false)}, want: new(false)},
		{name: "null sends nothing", rtv: &fcs.RealtimeVisibilityOptions{IngestReadOnlyEvents: types.BoolNull()}, want: nil},
		{name: "unknown sends nothing", rtv: &fcs.RealtimeVisibilityOptions{IngestReadOnlyEvents: types.BoolUnknown()}, want: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, fcs.IngestReadOnlyEventsRequest(tt.rtv))
		})
	}
}

func TestBuildPatchAccount_IngestReadOnlyEvents(t *testing.T) {
	ctx := context.Background()

	for _, value := range []bool{true, false} {
		model := fcs.CloudAWSAccountModel{
			AccountID: types.StringValue("123456789012"),
			RealtimeVisibility: &fcs.RealtimeVisibilityOptions{
				Enabled:              types.BoolValue(true),
				LogIngestionMethod:   types.StringValue("eventbridge"),
				Regions:              types.ListNull(types.StringType),
				IngestReadOnlyEvents: types.BoolValue(value),
			},
		}

		patch, diags := fcs.BuildPatchAccount(ctx, model, fcs.CloudAWSAccountModel{})
		require.False(t, diags.HasError(), "unexpected diagnostics: %v", diags)
		require.NotNil(t, patch.IngestReadonlyEvents, "value %v must be sent", value)
		assert.Equal(t, value, *patch.IngestReadonlyEvents)
	}
}

func TestValidateIngestReadOnlyEvents(t *testing.T) {
	rtv := func(enabled bool, method string, ingest types.Bool) *fcs.RealtimeVisibilityOptions {
		return &fcs.RealtimeVisibilityOptions{
			Enabled:              types.BoolValue(enabled),
			LogIngestionMethod:   types.StringValue(method),
			IngestReadOnlyEvents: ingest,
		}
	}

	tests := []struct {
		name      string
		rtv       *fcs.RealtimeVisibilityOptions
		wantError bool
	}{
		{name: "no realtime visibility", rtv: nil},
		{name: "true with eventbridge and enabled", rtv: rtv(true, "eventbridge", types.BoolValue(true))},
		{name: "false with s3", rtv: rtv(true, "s3", types.BoolValue(false))},
		{name: "false with disabled", rtv: rtv(false, "eventbridge", types.BoolValue(false))},
		{name: "unknown is not checked", rtv: rtv(true, "s3", types.BoolUnknown())},
		{name: "true with s3", rtv: rtv(true, "s3", types.BoolValue(true)), wantError: true},
		{name: "true with disabled", rtv: rtv(false, "eventbridge", types.BoolValue(true)), wantError: true},
		{
			name: "true with unknown method is not checked",
			rtv: &fcs.RealtimeVisibilityOptions{
				Enabled:              types.BoolValue(true),
				LogIngestionMethod:   types.StringUnknown(),
				IngestReadOnlyEvents: types.BoolValue(true),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var diags diag.Diagnostics
			fcs.ValidateIngestReadOnlyEvents(tt.rtv, &diags)
			assert.Equal(t, tt.wantError, diags.HasError(), "diagnostics: %v", diags)
		})
	}
}

func testAccCloudAwsAccountConfig_ingestReadOnlyEvents(accountID, method, ingest string) string {
	ingestLine := ""
	if ingest != "" {
		ingestLine = fmt.Sprintf("    ingest_readonly_events = %s\n", ingest)
	}
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled              = true
    cloudtrail_region    = "us-east-1"
    log_ingestion_method = "%s"
    log_ingestion_s3_bucket_name = %s
    log_ingestion_sns_topic_arn  = %s
%s  }
}
`, accountID, method,
		map[bool]string{true: `"test-cloudtrail-logs-bucket"`, false: "null"}[method == "s3"],
		map[bool]string{true: `"arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"`, false: "null"}[method == "s3"],
		ingestLine)
}

// TestAccCloudAWSAccount_IngestReadOnlyEvents needs a CID for which the API accepts ingest_readonly_events.
func TestAccCloudAWSAccount_IngestReadOnlyEvents(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config:      testAccCloudAwsAccountConfig_ingestReadOnlyEvents(accountID, "s3", "true"),
				ExpectError: regexp.MustCompile("ingest_readonly_events requires log_ingestion_method = 'eventbridge'"),
			},
			{
				Config: testAccCloudAwsAccountConfig_ingestReadOnlyEvents(accountID, "eventbridge", "true"),
				Check:  resource.TestCheckResourceAttr(resourceName, "realtime_visibility.ingest_readonly_events", "true"),
			},
			{
				Config: testAccCloudAwsAccountConfig_ingestReadOnlyEvents(accountID, "eventbridge", "false"),
				Check:  resource.TestCheckResourceAttr(resourceName, "realtime_visibility.ingest_readonly_events", "false"),
			},
			{
				Config: testAccCloudAwsAccountConfig_ingestReadOnlyEvents(accountID, "eventbridge", ""),
				Check:  resource.TestCheckResourceAttr(resourceName, "realtime_visibility.ingest_readonly_events", "false"),
			},
		},
	})
}
