package fcs

import (
	"context"
	"fmt"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_aws_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/config"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/scopes"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/tferrors"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

// Ensure the implementation satisfies the expected interfaces.
var (
	_ datasource.DataSource              = &cloudAwsAccountsDataSource{}
	_ datasource.DataSourceWithConfigure = &cloudAwsAccountsDataSource{}
)

// cloudAwsAccountsDataSource is the data source implementation.
type cloudAwsAccountsDataSource struct {
	client *client.CrowdStrikeAPISpecification
}

type cloudAWSAccountDataModel struct {
	AccountID                     types.String `tfsdk:"account_id"`
	OrganizationID                types.String `tfsdk:"organization_id"`
	TargetOUs                     types.List   `tfsdk:"target_ous"`
	IsOrgManagementAccount        types.Bool   `tfsdk:"is_organization_management_account"`
	ResourceNamePrefix            types.String `tfsdk:"resource_name_prefix"`
	ResourceNameSuffix            types.String `tfsdk:"resource_name_suffix"`
	AccountType                   types.String `tfsdk:"account_type"`
	ExternalID                    types.String `tfsdk:"external_id"`
	IntermediateRoleArn           types.String `tfsdk:"intermediate_role_arn"`
	IamRoleArn                    types.String `tfsdk:"iam_role_arn"`
	IamRoleName                   types.String `tfsdk:"iam_role_name"`
	EventbusName                  types.String `tfsdk:"eventbus_name"`
	EventbusArn                   types.String `tfsdk:"eventbus_arn"`
	CloudTrailRegion              types.String `tfsdk:"cloudtrail_region"`
	CloudTrailBucketName          types.String `tfsdk:"cloudtrail_bucket_name"`
	DspmRoleArn                   types.String `tfsdk:"dspm_role_arn"`
	DspmRoleName                  types.String `tfsdk:"dspm_role_name"`
	VulnerabilityScanningRoleArn  types.String `tfsdk:"vulnerability_scanning_role_arn"`
	VulnerabilityScanningRoleName types.String `tfsdk:"vulnerability_scanning_role_name"`
	AgentlessScanningRoleName     types.String `tfsdk:"agentless_scanning_role_name"`
	// Agentless scanning scanner role, and whether the agentless role names carry the resource affixes
	AgentlessScanningScannerRoleName types.String `tfsdk:"agentless_scanning_scanner_role_name"`
	AgentlessUseResourceAffixes      types.Bool   `tfsdk:"agentless_use_resource_affixes"`
	AssetInventoryEnabled            types.Bool   `tfsdk:"asset_inventory_enabled"`
	RealtimeVisibilityEnabled        types.Bool   `tfsdk:"realtime_visibility_enabled"`
	IngestReadOnlyEvents             types.Bool   `tfsdk:"ingest_readonly_events"`
	IDPEnabled                       types.Bool   `tfsdk:"idp_enabled"`
	SensorManagementEnabled          types.Bool   `tfsdk:"sensor_management_enabled"`
	DSPMEnabled                      types.Bool   `tfsdk:"dspm_enabled"`
	VulnerabilityScanningEnabled     types.Bool   `tfsdk:"vulnerability_scanning_enabled"`
}

type cloudAwsAccountsDataSourceModel struct {
	AccountID      types.String                `tfsdk:"account_id"`
	OrganizationID types.String                `tfsdk:"organization_id"`
	Accounts       []*cloudAWSAccountDataModel `tfsdk:"accounts"`
}

// NewCloudAwsAccountsDataSource is a helper function to simplify the provider implementation.
func NewCloudAwsAccountsDataSource() datasource.DataSource {
	return &cloudAwsAccountsDataSource{}
}

// Metadata returns the data source type name.
func (d *cloudAwsAccountsDataSource) Metadata(
	_ context.Context,
	req datasource.MetadataRequest,
	resp *datasource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_cloud_aws_account"
}

// Schema defines the schema for the data source.
func (d *cloudAwsAccountsDataSource) Schema(
	_ context.Context,
	_ datasource.SchemaRequest,
	resp *datasource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: fmt.Sprintf(
			"Falcon Cloud Security --- This data source provides information about AWS accounts in Falcon.\n\n%s",
			scopes.GenerateScopeDescription(cloudSecurityScopes),
		),
		Attributes: map[string]schema.Attribute{
			"account_id": schema.StringAttribute{
				Optional:    true,
				Description: "Filter the results to a specific AWS Account ID. When both account_id and organization_id are specified, only accounts matching both are returned",
			},
			"organization_id": schema.StringAttribute{
				Optional:    true,
				Description: "Filter the results to accounts within a specific AWS Organization. When both account_id and organization_id are specified, only accounts matching both are returned",
			},
			"accounts": schema.ListNestedAttribute{
				Computed:    true,
				Description: "The list of AWS accounts",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"account_id": schema.StringAttribute{
							Computed:    true,
							Description: "The AWS Account ID",
						},
						"organization_id": schema.StringAttribute{
							Computed:    true,
							Description: "The AWS Organization ID",
						},
						"target_ous": schema.ListAttribute{
							Computed:    true,
							ElementType: types.StringType,
							Description: "The list of AWS Organizational Units (OUs) targeted for this account",
						},
						"is_organization_management_account": schema.BoolAttribute{
							Computed:    true,
							Description: "Indicates whether this is the management account (formerly known as the root account) of an AWS Organization",
						},
						"account_type": schema.StringAttribute{
							Computed:    true,
							Description: "The AWS account type. Value is 'commercial' for Commercial cloud accounts. For GovCloud environments, value can be either 'commercial' or 'gov' depending on the account type",
						},
						"external_id": schema.StringAttribute{
							Computed:    true,
							Description: "The external ID used to assume the AWS IAM role",
						},
						"intermediate_role_arn": schema.StringAttribute{
							Computed:    true,
							Description: "The ARN of the intermediate role used to assume the AWS IAM role",
						},
						"iam_role_arn": schema.StringAttribute{
							Computed:    true,
							Description: "The ARN of the AWS IAM role used to access this AWS account",
						},
						"iam_role_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the AWS IAM role used to access this AWS account",
						},
						"eventbus_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the Amazon EventBridge used by CrowdStrike to forward messages",
						},
						"eventbus_arn": schema.StringAttribute{
							Computed:    true,
							Description: "The ARN of the Amazon EventBridge used by CrowdStrike to forward messages",
						},
						"cloudtrail_bucket_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the CloudTrail S3 bucket used for real-time visibility",
						},
						"cloudtrail_region": schema.StringAttribute{
							Computed:    true,
							Description: "The AWS region of the CloudTrail bucket",
						},
						"dspm_role_arn": schema.StringAttribute{
							Computed:    true,
							Description: "The ARN of the IAM role to be used by CrowdStrike DSPM",
						},
						"dspm_role_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the IAM role to be used by CrowdStrike DSPM",
						},
						"vulnerability_scanning_role_arn": schema.StringAttribute{
							Computed:    true,
							Description: "The ARN of the IAM role to be used by CrowdStrike Vulnerability Scanning",
						},
						"vulnerability_scanning_role_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the IAM role to be used by CrowdStrike Vulnerability Scanning",
						},
						"agentless_scanning_role_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the IAM role to be used by CrowdStrike Agentless Scanning (DSPM/Vulnerability scanning). If both are configured, the DSPM role takes precedence.",
						},
						"agentless_scanning_scanner_role_name": schema.StringAttribute{
							Computed:    true,
							Description: "The name of the IAM role to be used by the CrowdStrike Agentless Scanning (DSPM/Vulnerability scanning) scanners. Empty when CrowdStrike doesn't assign the scanner role name. If both are configured, the DSPM role takes precedence.",
						},
						"agentless_use_resource_affixes": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether the Agentless Scanning (DSPM/Vulnerability scanning) resource names of this registration carry the resource name prefix/suffix",
						},
						"asset_inventory_enabled": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether asset inventory is enabled",
						},
						"realtime_visibility_enabled": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether real-time visibility is enabled",
						},
						"ingest_readonly_events": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether read-only CloudTrail management events are ingested through EventBridge (the real-time visibility ingest_readonly_events setting). False when real-time visibility is disabled",
						},
						"idp_enabled": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether Identity Protection is enabled",
						},
						"sensor_management_enabled": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether 1-click sensor deployment is enabled",
						},
						"dspm_enabled": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether Data Security Posture Management is enabled",
						},
						"vulnerability_scanning_enabled": schema.BoolAttribute{
							Computed:    true,
							Description: "Whether Vulnerability Scanning is enabled",
						},
						"resource_name_prefix": schema.StringAttribute{
							Optional:    true,
							Computed:    true,
							Description: "The prefix to be added to all resource names",
						},
						"resource_name_suffix": schema.StringAttribute{
							Optional:    true,
							Computed:    true,
							Description: "The suffix to be added to all resource names",
						},
					},
				},
			},
		},
	}
}

func (d *cloudAwsAccountsDataSource) getCloudAccounts(
	ctx context.Context,
	accounts []string,
	organizations []string,
) ([]*models.DomainCloudAWSAccountV1, diag.Diagnostics) {
	var diags diag.Diagnostics
	tflog.Debug(
		ctx,
		"[datasource] Getting Cloud AWS Accounts ",
		map[string]interface{}{"accounts": accounts, "organizations": organizations},
	)
	res, status, err := d.client.CloudAwsRegistration.CloudRegistrationAwsGetAccounts(
		&cloud_aws_registration.CloudRegistrationAwsGetAccountsParams{
			Context:         ctx,
			Ids:             accounts,
			OrganizationIds: organizations,
		},
	)
	if err != nil {
		if _, ok := err.(*cloud_aws_registration.CloudRegistrationAwsGetAccountsForbidden); ok {
			diags.Append(tferrors.NewForbiddenError(tferrors.Read, cloudSecurityScopes))
			return nil, diags
		}
		diags.Append(tferrors.NewOperationError(tferrors.Read, err))
		return nil, diags
	}
	if status != nil {
		for _, apiErr := range status.Payload.Errors {
			diags.Append(tferrors.NewOperationError(
				tferrors.Read,
				fmt.Errorf("API error (code %d): %s", *apiErr.Code, *apiErr.Message),
			))
		}
		return nil, diags
	}
	return res.Payload.Resources, diags
}

// Read refreshes the Terraform state with the latest data.
func (d *cloudAwsAccountsDataSource) Read(
	ctx context.Context,
	req datasource.ReadRequest,
	resp *datasource.ReadResponse,
) {
	var data cloudAwsAccountsDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var accountIDs []string
	if accountFilter := data.AccountID.ValueString(); accountFilter != "" {
		accountIDs = []string{accountFilter}
	}

	var organizationIDs []string
	if orgFilter := data.OrganizationID.ValueString(); orgFilter != "" {
		organizationIDs = []string{orgFilter}
	}

	cloudAccounts, diags := d.getCloudAccounts(ctx, accountIDs, organizationIDs)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	data.Accounts = make([]*cloudAWSAccountDataModel, 0)
	for _, a := range cloudAccounts {
		if a == nil {
			continue
		}

		// Create a temporary model to populate using shared logic
		tempModel := &cloudAWSAccountModel{
			// Initialize empty structures for optional features
			AssetInventory:        &assetInventoryOptions{},
			RealtimeVisibility:    &realtimeVisibilityOptions{},
			IDP:                   &idpOptions{},
			SensorManagement:      &sensorManagementOptions{},
			DSPM:                  &dspmOptions{},
			VulnerabilityScanning: &vulnerabilityScanningOptions{},
		}

		// Use shared logic to populate the model
		if diags := tempModel.wrap(ctx, a); diags.HasError() {
			resp.Diagnostics.Append(diags...)
			continue
		}

		m := &cloudAWSAccountDataModel{
			AccountID:                        tempModel.AccountID,
			OrganizationID:                   tempModel.OrganizationID,
			TargetOUs:                        tempModel.TargetOUs,
			IsOrgManagementAccount:           tempModel.IsOrgManagementAccount,
			AccountType:                      tempModel.AccountType,
			ExternalID:                       tempModel.ExternalID,
			IntermediateRoleArn:              tempModel.IntermediateRoleArn,
			IamRoleArn:                       tempModel.IamRoleArn,
			IamRoleName:                      tempModel.IamRoleName,
			EventbusName:                     tempModel.EventbusName,
			EventbusArn:                      tempModel.EventbusArn,
			CloudTrailBucketName:             tempModel.CloudTrailBucketName,
			CloudTrailRegion:                 tempModel.RealtimeVisibility.CloudTrailRegion,
			DspmRoleArn:                      tempModel.DspmRoleArn,
			DspmRoleName:                     tempModel.DspmRoleName,
			VulnerabilityScanningRoleArn:     tempModel.VulnerabilityScanningRoleArn,
			VulnerabilityScanningRoleName:    tempModel.VulnerabilityScanningRoleName,
			AgentlessScanningRoleName:        tempModel.AgentlessScanningRoleName,
			AgentlessScanningScannerRoleName: tempModel.AgentlessScanningScannerRoleName,
			AgentlessUseResourceAffixes:      tempModel.AgentlessUseResourceAffixes,
			AssetInventoryEnabled:            tempModel.AssetInventory.Enabled,
			RealtimeVisibilityEnabled:        tempModel.RealtimeVisibility.Enabled,
			IngestReadOnlyEvents:             tempModel.RealtimeVisibility.IngestReadOnlyEvents,
			IDPEnabled:                       tempModel.IDP.Enabled,
			SensorManagementEnabled:          tempModel.SensorManagement.Enabled,
			DSPMEnabled:                      tempModel.DSPM.Enabled,
			VulnerabilityScanningEnabled:     tempModel.VulnerabilityScanning.Enabled,
			ResourceNamePrefix:               types.StringValue(a.ResourceNamePrefix),
			ResourceNameSuffix:               types.StringValue(a.ResourceNameSuffix),
		}

		data.Accounts = append(data.Accounts, m)
	}

	// Set state
	diags = resp.State.Set(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Configure adds the provider configured client to the data source.
func (d *cloudAwsAccountsDataSource) Configure(
	_ context.Context,
	req datasource.ConfigureRequest,
	resp *datasource.ConfigureResponse,
) {
	if req.ProviderData == nil {
		return
	}

	cfg, ok := req.ProviderData.(config.ProviderConfig)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf(
				"Expected config.ProviderConfig, got: %T. Please report this issue to the provider developers.",
				req.ProviderData,
			),
		)
		return
	}

	d.client = cfg.Client
}
