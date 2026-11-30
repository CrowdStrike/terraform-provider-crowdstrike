package cloudgoogleregistration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func testDSPMServicePermissions(t *testing.T, permissions map[string]bool) types.Map {
	t.Helper()
	m, diags := types.MapValueFrom(context.Background(), types.BoolType, permissions)
	if diags.HasError() {
		t.Fatalf("building dspm_service_permissions: %v", diags)
	}
	return m
}

func testAgentlessScanningSettingsObject(t *testing.T, dspm types.Map) types.Object {
	t.Helper()
	ctx := context.Background()

	regions, diags := types.SetValueFrom(ctx, types.StringType, []string{"us-central1"})
	if diags.HasError() {
		t.Fatalf("building regions: %v", diags)
	}

	settings := agentlessScanningSettingsModel{
		WIFPrincipal:             types.StringValue("principal://test"),
		DeploymentVersion:        types.StringValue("1.4.0"),
		Regions:                  regions,
		HostProjectID:            types.StringNull(),
		OrgID:                    types.StringNull(),
		NetworkConfigurationType: types.StringValue("managed"),
		CustomNetwork:            types.ObjectNull((&networkConfigModel{}).AttributeTypes()),
		Infra:                    types.MapNull(types.ObjectType{AttrTypes: (&infraProjectModel{}).AttributeTypes()}),
		DSPMServicePermissions:   dspm,
	}

	obj, diags := settings.ToObject(ctx)
	if diags.HasError() {
		t.Fatalf("building settings object: %v", diags)
	}

	return obj
}

func readDSPMServicePermissions(t *testing.T, dspmSettings *models.GcpAgentlessScanningSettings) types.Map {
	t.Helper()
	ctx := context.Background()

	var state cloudGoogleRegistrationSettingsModel
	diags := state.wrapAgentlessScanningSettings(ctx, dspmSettings, dspmSettings)
	if diags.HasError() {
		t.Fatalf("wrapAgentlessScanningSettings: %v", diags)
	}

	var settings agentlessScanningSettingsModel
	diags = settings.FromObject(ctx, state.AgentlessScanningSettings)
	if diags.HasError() {
		t.Fatalf("reading settings object: %v", diags)
	}

	return settings.DSPMServicePermissions
}

func TestMarshalAgentlessScanningSettingsDSPMServicePermissions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dspm := testDSPMServicePermissions(t, map[string]bool{"gcs": false, "bigquery": true, "disk": true})

	req := &models.DtoUpdateGCPRegistrationRequest{}
	diags := marshalAgentlessScanningSettings(ctx, testAgentlessScanningSettingsObject(t, dspm), req)
	if diags.HasError() {
		t.Fatalf("marshalAgentlessScanningSettings: %v", diags)
	}

	dspmJSON, err := json.Marshal(req.DspmSettings.UserInputs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"dspm_service_permissions":{"bigquery":true,"disk":true,"gcs":false}`, `"regions":["us-central1"]`} {
		if !strings.Contains(string(dspmJSON), want) {
			t.Errorf("dspm user inputs missing %s: %s", want, dspmJSON)
		}
	}

	vulnJSON, err := json.Marshal(req.VulnerabilityScanningSettings.UserInputs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(vulnJSON), "dspm_service_permissions") {
		t.Errorf("vulnerability scanning user inputs carry service permissions: %s", vulnJSON)
	}
	if !strings.Contains(string(vulnJSON), `"regions":["us-central1"]`) {
		t.Errorf("vulnerability scanning user inputs missing shared fields: %s", vulnJSON)
	}

	got := readDSPMServicePermissions(t, req.DspmSettings)
	if !got.Equal(dspm) {
		t.Errorf("dspm_service_permissions round trip: got %v, want %v", got, dspm)
	}
}

func TestMarshalAgentlessScanningSettingsWithoutDSPMServicePermissions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	req := &models.DtoUpdateGCPRegistrationRequest{}
	diags := marshalAgentlessScanningSettings(ctx, testAgentlessScanningSettingsObject(t, types.MapNull(types.BoolType)), req)
	if diags.HasError() {
		t.Fatalf("marshalAgentlessScanningSettings: %v", diags)
	}

	dspmJSON, err := json.Marshal(req.DspmSettings.UserInputs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dspmJSON), "dspm_service_permissions") {
		t.Errorf("dspm user inputs carry service permissions: %s", dspmJSON)
	}

	got := readDSPMServicePermissions(t, req.DspmSettings)
	if !got.IsNull() {
		t.Errorf("expected null dspm_service_permissions, got %v", got)
	}
}

func TestFlattenDSPMServicePermissionsNull(t *testing.T) {
	t.Parallel()

	for name, settings := range map[string]*models.GcpAgentlessScanningSettings{
		"no settings":    nil,
		"no user inputs": {},
		"no values":      {UserInputs: &models.GcpAgentlessScanningUserInputs{Regions: []string{"us-central1"}}},
		"empty map":      {UserInputs: &models.GcpAgentlessScanningUserInputs{DspmServicePermissions: map[string]bool{}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, diags := flattenDSPMServicePermissions(context.Background(), settings)
			if diags.HasError() {
				t.Fatalf("flattenDSPMServicePermissions: %v", diags)
			}
			if !got.IsNull() {
				t.Errorf("expected null, got %v", got)
			}
		})
	}
}

func TestFlattenDSPMServicePermissionsPartial(t *testing.T) {
	t.Parallel()

	got, diags := flattenDSPMServicePermissions(context.Background(), &models.GcpAgentlessScanningSettings{
		UserInputs: &models.GcpAgentlessScanningUserInputs{DspmServicePermissions: map[string]bool{"gcs": false}},
	})
	if diags.HasError() {
		t.Fatalf("flattenDSPMServicePermissions: %v", diags)
	}

	want := testDSPMServicePermissions(t, map[string]bool{"gcs": false})
	if !got.Equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestValidateDSPMServicePermissionsFeature(t *testing.T) {
	t.Parallel()

	dspm := testDSPMServicePermissions(t, map[string]bool{"gcs": false})
	nullDSPM := types.MapNull(types.BoolType)

	cspm := "cspm"
	registration := func(features ...string) *models.DtoGCPRegistration {
		return &models.DtoGCPRegistration{Products: []*models.DomainProductFeatures{{Product: &cspm, Features: features}}}
	}

	for name, tc := range map[string]struct {
		dspm         types.Map
		registration *models.DtoGCPRegistration
		wantErr      bool
	}{
		"vulnerability scanning only": {dspm: dspm, registration: registration(featureVulnerabilityScanning), wantErr: true},
		"dspm enabled":                {dspm: dspm, registration: registration(featureDSPM)},
		"no dspm_service_permissions": {dspm: nullDSPM, registration: registration(featureVulnerabilityScanning)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			data := cloudGoogleRegistrationSettingsModel{
				RegistrationID:            types.StringValue("reg-1"),
				AgentlessScanningSettings: testAgentlessScanningSettingsObject(t, tc.dspm),
			}
			diags := validateDSPMServicePermissionsFeature(context.Background(), &data, tc.registration)
			if diags.HasError() != tc.wantErr {
				t.Fatalf("HasError() = %v, want %v: %v", diags.HasError(), tc.wantErr, diags)
			}
			if tc.wantErr && !strings.Contains(diags[0].Detail(), "dspm_service_permissions requires DSPM to be enabled") {
				t.Errorf("unexpected detail: %s", diags[0].Detail())
			}
		})
	}
}

func TestDSPMServicePermissionsSchemaValidators(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var schemaResp resource.SchemaResponse
	(&cloudGoogleRegistrationSettingsResource{}).Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	agentless, ok := schemaResp.Schema.Attributes["agentless_scanning_settings"].(schema.SingleNestedAttribute)
	if !ok {
		t.Fatalf("agentless_scanning_settings is not a SingleNestedAttribute")
	}
	dspmAttr, ok := agentless.Attributes["dspm_service_permissions"].(schema.MapAttribute)
	if !ok {
		t.Fatalf("dspm_service_permissions is not a MapAttribute")
	}

	validate := func(value types.Map) bool {
		var resp validator.MapResponse
		for _, v := range dspmAttr.Validators {
			v.ValidateMap(ctx, validator.MapRequest{
				Path:        path.Root("agentless_scanning_settings").AtName("dspm_service_permissions"),
				ConfigValue: value,
			}, &resp)
		}
		return resp.Diagnostics.HasError()
	}

	nullValue, diags := types.MapValue(types.BoolType, map[string]attr.Value{"gcs": types.BoolNull()})
	if diags.HasError() {
		t.Fatalf("building map with a null value: %v", diags)
	}

	for name, tc := range map[string]struct {
		value   types.Map
		wantErr bool
	}{
		"every supported service": {value: testDSPMServicePermissions(t, map[string]bool{"gcs": true, "bigquery": false, "cloudsql": true, "disk": false})},
		"one service false":       {value: testDSPMServicePermissions(t, map[string]bool{"disk": false})},
		"empty map":               {value: testDSPMServicePermissions(t, map[string]bool{}), wantErr: true},
		"unsupported service":     {value: testDSPMServicePermissions(t, map[string]bool{"gcs": true, "s3": true}), wantErr: true},
		"null value":              {value: nullValue, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := validate(tc.value); got != tc.wantErr {
				t.Errorf("HasError() = %v, want %v", got, tc.wantErr)
			}
		})
	}
}
