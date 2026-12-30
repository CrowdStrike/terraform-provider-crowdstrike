package provider

import (
	"context"
	"fmt"
	"net/http"
	"os"

	"github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/cid"
	cidgroup "github.com/crowdstrike/terraform-provider-crowdstrike/internal/cid_group"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/clientoverrides"
	cloudcompliance "github.com/crowdstrike/terraform-provider-crowdstrike/internal/cloud_compliance"
	cloudgoogleregistration "github.com/crowdstrike/terraform-provider-crowdstrike/internal/cloud_google_registration"
	cloudgroup "github.com/crowdstrike/terraform-provider-crowdstrike/internal/cloud_group"
	cloudsecurity "github.com/crowdstrike/terraform-provider-crowdstrike/internal/cloud_security"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/config"
	containerregistry "github.com/crowdstrike/terraform-provider-crowdstrike/internal/container_registry"
	contentupdatepolicy "github.com/crowdstrike/terraform-provider-crowdstrike/internal/content_update_policy"
	correlationrules "github.com/crowdstrike/terraform-provider-crowdstrike/internal/correlation_rules"
	customioc "github.com/crowdstrike/terraform-provider-crowdstrike/internal/custom_ioc"
	dataprotection "github.com/crowdstrike/terraform-provider-crowdstrike/internal/data_protection"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/fcs"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/fim"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/firewall"
	fusionsoar "github.com/crowdstrike/terraform-provider-crowdstrike/internal/fusion_soar"
	hostgroups "github.com/crowdstrike/terraform-provider-crowdstrike/internal/host_groups"
	installtoken "github.com/crowdstrike/terraform-provider-crowdstrike/internal/install_token"
	ioaexclusion "github.com/crowdstrike/terraform-provider-crowdstrike/internal/ioa_exclusion"
	ioarulegroup "github.com/crowdstrike/terraform-provider-crowdstrike/internal/ioa_rule_group"
	itautomation "github.com/crowdstrike/terraform-provider-crowdstrike/internal/it_automation"
	mlcertificateexclusion "github.com/crowdstrike/terraform-provider-crowdstrike/internal/ml_certificate_exclusion"
	mlfilepathexclusion "github.com/crowdstrike/terraform-provider-crowdstrike/internal/ml_file_path_exclusion"
	networkcontainment "github.com/crowdstrike/terraform-provider-crowdstrike/internal/network_containment"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/ngsiem"
	preventionpolicy "github.com/crowdstrike/terraform-provider-crowdstrike/internal/prevention_policy"
	responsepolicy "github.com/crowdstrike/terraform-provider-crowdstrike/internal/response_policy"
	rtrputfile "github.com/crowdstrike/terraform-provider-crowdstrike/internal/rtr_put_file"
	rtrscript "github.com/crowdstrike/terraform-provider-crowdstrike/internal/rtr_script"
	sensorupdatepolicy "github.com/crowdstrike/terraform-provider-crowdstrike/internal/sensor_update_policy"
	sensorvisibilityexclusion "github.com/crowdstrike/terraform-provider-crowdstrike/internal/sensor_visibility_exclusion"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/testconfig"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/user"
	usergroup "github.com/crowdstrike/terraform-provider-crowdstrike/internal/user_group"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/logging"
)

// Ensure ScaffoldingProvider satisfies various provider interfaces.
var (
	_ provider.Provider              = &CrowdStrikeProvider{}
	_ provider.ProviderWithFunctions = &CrowdStrikeProvider{}
)

// CrowdStrikeProvider defines the provider implementation.
type CrowdStrikeProvider struct {
	// version is set to the provider version on release, "dev" when the
	// provider is built and ran locally, and "test" when running acceptance
	// testing.
	version string
}

// CrowdStrikeProviderModel  the provider data model.
type CrowdStrikeProviderModel struct {
	Cloud        types.String `tfsdk:"cloud"`
	ClientSecret types.String `tfsdk:"client_secret"`
	ClientId     types.String `tfsdk:"client_id"`
	MemberCID    types.String `tfsdk:"member_cid"`
	HostOverride types.String `tfsdk:"host_override"`
}

func (p *CrowdStrikeProvider) Metadata(
	ctx context.Context,
	req provider.MetadataRequest,
	resp *provider.MetadataResponse,
) {
	resp.TypeName = "crowdstrike"
	resp.Version = p.version
}

func (p *CrowdStrikeProvider) Schema(
	ctx context.Context,
	req provider.SchemaRequest,
	resp *provider.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Use the CrowdStrike provider to interact & manage many resources supported by the CrowdStrike Falcon Platform. You must configure the provider with your CrowdStrike API credentials before you can use it.",
		Attributes: map[string]schema.Attribute{
			"client_id": schema.StringAttribute{
				MarkdownDescription: "Falcon Client Id for authenticating to the CrowdStrike APIs. Will use FALCON_CLIENT_ID environment variable when left blank.",
				Optional:            true,
				Sensitive:           true,
			},
			"client_secret": schema.StringAttribute{
				MarkdownDescription: "Falcon Client Secret used for authenticating to the CrowdStrike APIs. Will use FALCON_CLIENT_SECRET environment variable when left blank.",
				Optional:            true,
				Sensitive:           true,
			},
			"member_cid": schema.StringAttribute{
				MarkdownDescription: "For MSSP Master CIDs, optionally lock the token to act on behalf of this member CID",
				Optional:            true,
				Sensitive:           false,
			},
			"host_override": schema.StringAttribute{
				MarkdownDescription: "Override the host used when communicating with the CrowdStrike APIs. Will use HOST_OVERRIDE environment variable when left blank. This is primarily used for testing and should not be set in normal usage.",
				Optional:            true,
			},
			"cloud": schema.StringAttribute{
				MarkdownDescription: "Falcon Cloud to authenticate to. Valid values are `autodiscover`, `us-1`, `us-2`, `us-3`, `eu-1`, `us-gov-1`, `us-gov-2`. Defaults to the `FALCON_CLOUD` environment variable when left blank. GovCloud regions (`us-gov-1`, `us-gov-2`) do not support `autodiscover`, so this value must be set explicitly (either here or via `FALCON_CLOUD`) when authenticating to those clouds.",
				Optional:            true,
				Validators: []validator.String{
					stringvalidator.OneOfCaseInsensitive(
						"autodiscover",
						"us-1",
						"us-2",
						"us-3",
						"eu-1",
						"us-gov-1",
						"us-gov-2",
					),
				},
			},
		},
	}
}

func (p *CrowdStrikeProvider) Configure(
	ctx context.Context,
	req provider.ConfigureRequest,
	resp *provider.ConfigureResponse,
) {
	var model CrowdStrikeProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &model)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if model.Cloud.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("cloud"),
			"Unknown CrowdStrike API Cloud",
			"The provider cannot create the CrowdStrike API client as there is an unknown configuration value for the CrowdStrike API cloud. "+
				"Either target apply the source of the value first, set the value statically in the configuration, or use the FALCON_CLOUD environment variable.",
		)
	}

	if model.ClientId.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_id"),
			"Unknown CrowdStrike API Client ID",
			"The provider cannot create the CrowdStrike API client as there is an unknown configuration value for the CrowdStrike API Client ID. "+
				"Either target apply the source of the value first, set the value statically in the configuration, or use the FALCON_CLIENT_ID environment variable.",
		)
	}

	if model.ClientSecret.IsUnknown() {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_secret"),
			"Unknown CrowdStrike API Client Secret",
			"The provider cannot create the CrowdStrike API client as there is an unknown configuration value for the CrowdStrike API Client Secret. "+
				"Either target apply the source of the value first, set the value statically in the configuration, or use the FALCON_CLIENT_SECRET environment variable.",
		)
	}

	if resp.Diagnostics.HasError() {
		return
	}

	// Default to env variables, but override
	// with Terraform configuration if set.
	cloud := os.Getenv("FALCON_CLOUD")
	clientId := os.Getenv("FALCON_CLIENT_ID")
	clientSecret := os.Getenv("FALCON_CLIENT_SECRET")
	hostOverride := os.Getenv("HOST_OVERRIDE")

	if !model.Cloud.IsNull() {
		cloud = model.Cloud.ValueString()
	}

	if cloud == "" {
		cloud = "autodiscover"
	}

	if !model.ClientId.IsNull() {
		clientId = model.ClientId.ValueString()
	}

	if !model.ClientSecret.IsNull() {
		clientSecret = model.ClientSecret.ValueString()
	}

	if !model.HostOverride.IsNull() {
		hostOverride = model.HostOverride.ValueString()
	}

	if clientId == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_id"),
			"Missing CrowdStrike API Client ID",
			"The provider cannot create the CrowdStrike API client as there is a missing or empty value for the CrowdStrike API Client ID. "+
				"Set the client_id value in the configuration or use the FALCON_CLIENT_ID environment variable. "+
				"If either is already set, ensure the value is not empty.",
		)
	}

	if clientSecret == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root("client_secret"),
			"Missing CrowdStrike API Client Secret",
			"The provider cannot create the CrowdStrike API client as there is a missing or empty value for the CrowdStrike API Client Secret. "+
				"Set the client_secret value in the configuration or use the FALCON_CLIENT_SECRET environment variable. "+
				"If either is already set, ensure the value is not empty.",
		)
	}

	if resp.Diagnostics.HasError() {
		return
	}

	ctx = tflog.SetField(ctx, "crowdstrike_cloud", cloud)
	ctx = tflog.SetField(ctx, "crowdstrike_client_id", clientId)
	ctx = tflog.SetField(ctx, "crowdstrike_client_secret", clientSecret)
	ctx = tflog.SetField(ctx, "crowdstrike_member_cid", model.MemberCID.ValueString())
	ctx = tflog.MaskFieldValuesWithFieldKeys(ctx, "crowdstrike_client_id")
	ctx = tflog.MaskFieldValuesWithFieldKeys(ctx, "crowdstrike_client_secret")

	tflog.Debug(ctx, "Configuring CrowdStrike client")

	var falconClient *client.CrowdStrikeAPISpecification
	var err error

	// During acceptance tests, use the cached client to avoid re-authentication
	// Check if version is "test" AND a cached client exists
	if p.version == "test" {
		cachedClient := testconfig.GetTestClient()
		if cachedClient != nil {
			falconClient = cachedClient
			tflog.Debug(ctx, "Using cached test client")
		} else {
			// Fall through to create a new client
			tflog.Debug(ctx, "No cached test client available, creating new client")
		}
	}

	if falconClient == nil {
		tflog.Debug(ctx, "Creating new CrowdStrike API client")
		apiConfig := falcon.ApiConfig{
			Cloud:             falcon.Cloud(cloud),
			ClientId:          clientId,
			ClientSecret:      clientSecret,
			UserAgentOverride: fmt.Sprintf("terraform-provider-crowdstrike/%s", p.version),
			Context:           context.Background(),
			HostOverride:      hostOverride,
			TransportDecorator: falcon.TransportDecorator(func(r http.RoundTripper) http.RoundTripper {
				return logging.NewLoggingHTTPTransport(r)
			}),
		}

		if !model.MemberCID.IsNull() {
			apiConfig.MemberCID = model.MemberCID.ValueString()
		}

		falconClient, err = falcon.NewClient(&apiConfig)
		if err != nil {
			resp.Diagnostics.AddError(
				"Unable to Create CrowdStrike API Client",
				"An unexpected error occurred when creating the CrowdStrike API client. "+
					"If the error is not clear, please open a issue here: https://github.com/CrowdStrike/terraform-provider-crowdstrike\n\n"+
					"CrowdStrike Client Error: "+err.Error(),
			)
			return
		}
		clientoverrides.RegisterYAMLProducer(falconClient)
	}

	providerConfig := config.ProviderConfig{
		ClientId: clientId,
		Client:   falconClient,
	}
	resp.DataSourceData = providerConfig
	resp.ResourceData = providerConfig

	tflog.Info(ctx, "Configured CrowdStrike client", map[string]any{"success": true})
}

func (p *CrowdStrikeProvider) Resources(ctx context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		cidgroup.NewCIDGroupResource,
		correlationrules.NewCorrelationRuleResource,
		fusionsoar.NewFusionWorkflowResource,
		sensorupdatepolicy.NewSensorUpdatePolicyResource,
		sensorupdatepolicy.NewDefaultSensorUpdatePolicyResource,
		sensorupdatepolicy.NewSensorUpdatePolicyHostGroupAttachmentResource,
		sensorupdatepolicy.NewSensorUpdatePolicyPrecedenceResource,
		hostgroups.NewHostGroupResource,
		preventionpolicy.NewPreventionPolicyWindowsResource,
		preventionpolicy.NewDefaultPreventionPolicyMacResource,
		preventionpolicy.NewDefaultPreventionPolicyLinuxResource,
		preventionpolicy.NewDefaultPreventionPolicyWindowsResource,
		preventionpolicy.NewPreventionPolicyLinuxResource,
		preventionpolicy.NewPreventionPolicyMacResource,
		preventionpolicy.NewPreventionPolicyAttachmentResource,
		preventionpolicy.NewPreventionPolicyPrecedenceResource,
		fim.NewFIMPolicyResource,
		fim.NewFilevantageRuleGroupResource,
		fim.NewFilevantagePolicyPrecedenceResource,
		fim.NewFilevantagePolicyAttachmentResource,
		fcs.NewCloudAWSAccountResource,
		fcs.NewCloudAzureTenantEventhubSettingsResource,
		fcs.NewCloudAzureTenantResource,
		cloudgoogleregistration.NewCloudGoogleRegistrationResource,
		cloudgoogleregistration.NewCloudGoogleRegistrationSettingsResource,
		cloudgoogleregistration.NewCloudGoogleWorkspaceRegistrationResource,
		cloudgoogleregistration.NewCloudGoogleWorkspaceRegistrationSettingsResource,
		contentupdatepolicy.NewContentPolicyResource,
		contentupdatepolicy.NewDefaultContentUpdatePolicyResource,
		contentupdatepolicy.NewContentUpdatePolicyPrecedenceResource,
		contentupdatepolicy.NewContentUpdatePolicyAttachmentResource,
		mlcertificateexclusion.NewMLCertificateExclusionResource,
		sensorvisibilityexclusion.NewSensorVisibilityExclusionResource,
		sensorvisibilityexclusion.NewSensorVisibilityExclusionAttachmentResource,
		mlfilepathexclusion.NewMLFilePathExclusionResource,
		itautomation.NewItAutomationTaskResource,
		itautomation.NewItAutomationTaskGroupResource,
		itautomation.NewItAutomationPolicyResource,
		itautomation.NewItAutomationDefaultPolicyResource,
		itautomation.NewItAutomationPolicyPrecedenceResource,
		itautomation.NewItAutomationScheduledTaskResource,
		cloudsecurity.NewCloudSecurityCustomRuleResource,
		cloudsecurity.NewCloudSecurityIomCustomRuleResource,
		cloudsecurity.NewCloudSecurityKacPolicyResource,
		cloudsecurity.NewCloudSecurityKacPolicyPrecedenceResource,
		cloudsecurity.NewCloudSecurityKacCustomRuleResource,
		cloudcompliance.NewCloudComplianceCustomFrameworkResource,
		cloudgroup.NewCloudGroupResource,
		cloudsecurity.NewCloudSecuritySuppressionRuleResource,
		dataprotection.NewDataProtectionContentPatternResource,
		dataprotection.NewDataProtectionPolicyResource,
		dataprotection.NewDataProtectionSensitivityLabelResource,
		responsepolicy.NewResponsePolicyResource,
		responsepolicy.NewResponsePolicyPrecedenceResource,
		rtrscript.NewRTRScriptResource,
		rtrputfile.NewRtrPutFileResource,
		ioaexclusion.NewIOAExclusionResource,
		ioarulegroup.NewIOARuleGroupResource,
		usergroup.NewUserGroupResource,
		user.NewUserRoleAssignmentResource,
		user.NewUserResource,
		installtoken.NewInstallTokenResource,
		firewall.NewFirewallRuleGroupResource,
		firewall.NewFirewallPolicyResource,
		firewall.NewFirewallPolicyPrecedenceResource,
		customioc.NewCustomIOCResource,
		containerregistry.NewContainerRegistryResource,
		ngsiem.NewDataConnectorConfigResource,
		ngsiem.NewDataConnectionResource,
		ngsiem.NewDataConnectionTokenResource,
		cloudsecurity.NewCloudSecurityIacCustomRuleResource,
		networkcontainment.NewNetworkContainmentAllowlistRuleResource,
	}
}

func (p *CrowdStrikeProvider) DataSources(ctx context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		sensorupdatepolicy.NewSensorUpdateBuildsDataSource,
		sensorupdatepolicy.NewSensorUpdatePoliciesDataSource,
		sensorvisibilityexclusion.NewSensorVisibilityExclusionsDataSource,
		fcs.NewCloudAwsAccountsDataSource,
		fcs.NewCloudAwsAccountValidationDataSource,
		fcs.NewCloudAzureTenantDataSource,
		contentupdatepolicy.NewContentCategoryVersionsDataSource,
		contentupdatepolicy.NewContentUpdatePoliciesDataSource,
		cloudsecurity.NewCloudSecurityRulesDataSource,
		cloudsecurity.NewCloudSecuritySuppressionRulesDataSource,
		cloudsecurity.NewCloudRiskFindingsDataSource,
		cloudcompliance.NewCloudComplianceFrameworkControlDataSource,
		cloudcompliance.NewCloudComplianceFrameworkDataSource,
		cloudcompliance.NewCloudComplianceFrameworksDataSource,
		preventionpolicy.NewPreventionPoliciesDataSource,
		fim.NewFilevantagePoliciesDataSource,
		firewall.NewFirewallPoliciesDataSource,
		firewall.NewFirewallRuleGroupsDataSource,
		hostgroups.NewHostGroupDataSource,
		hostgroups.NewHostGroupMembersDataSource,
		cloudgroup.NewCloudGroupDataSource,
		cidgroup.NewCIDGroupDataSource,
		cid.NewCIDDataSource,
		rtrscript.NewRTRScriptDataSource,
		rtrputfile.NewRtrPutFileDataSource,
		itautomation.NewItAutomationTaskGroupsDataSource,
		itautomation.NewItAutomationPoliciesDataSource,
		itautomation.NewItAutomationTasksDataSource,
		containerregistry.NewContainerRegistryDataSource,
		correlationrules.NewCorrelationRulesDataSource,
		ngsiem.NewDataConnectorDataSource,
		ngsiem.NewDataConnectorsDataSource,
		user.NewUserRolesDataSource,
		user.NewUserDataSource,
		dataprotection.NewFileTypeDataSource,
		dataprotection.NewDataProtectionPolicyDataSource,
		dataprotection.NewDataProtectionSensitivityLabelDataSource,
		networkcontainment.NewNetworkContainmentAllowlistRulesDataSource,
	}
}

func (p *CrowdStrikeProvider) Functions(ctx context.Context) []func() function.Function {
	return []func() function.Function{}
}

func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &CrowdStrikeProvider{
			version: version,
		}
	}
}
