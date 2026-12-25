package fcs

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_aws_registration"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/config"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/framework/validators"
	privatestate "github.com/crowdstrike/terraform-provider-crowdstrike/internal/private_state"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/scopes"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/tferrors"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/utils"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

type cloudAWSAccountResource struct {
	client *client.CrowdStrikeAPISpecification
}

type assetInventoryOptions struct {
	Enabled  types.Bool   `tfsdk:"enabled"`
	RoleName types.String `tfsdk:"role_name"`
}
type realtimeVisibilityOptions struct {
	Enabled                    types.Bool   `tfsdk:"enabled"`
	CloudTrailRegion           types.String `tfsdk:"cloudtrail_region"`
	UseExistingCloudTrail      types.Bool   `tfsdk:"use_existing_cloudtrail"`
	LogIngestionMethod         types.String `tfsdk:"log_ingestion_method"`
	LogIngestionS3BucketName   types.String `tfsdk:"log_ingestion_s3_bucket_name"`
	LogIngestionSnsTopicArn    types.String `tfsdk:"log_ingestion_sns_topic_arn"`
	LogIngestionS3BucketPrefix types.String `tfsdk:"log_ingestion_s3_bucket_prefix"`
	LogIngestionKmsKeyArn      types.String `tfsdk:"log_ingestion_kms_key_arn"`
	Regions                    types.List   `tfsdk:"regions"`
	IngestReadOnlyEvents       types.Bool   `tfsdk:"ingest_readonly_events"`
}

type idpOptions struct {
	Enabled types.Bool   `tfsdk:"enabled"`
	Status  types.String `tfsdk:"status"`
}

type sensorManagementOptions struct {
	Enabled types.Bool `tfsdk:"enabled"`
}

type dspmOptions struct {
	Enabled  types.Bool   `tfsdk:"enabled"`
	RoleName types.String `tfsdk:"role_name"`
}

type vulnerabilityScanningOptions struct {
	Enabled  types.Bool   `tfsdk:"enabled"`
	RoleName types.String `tfsdk:"role_name"`
}

// cloudStateKey the private state key used in terraform.
const cloudStateKey = "accountState"

// cloudAccState tracks if the cloud registration account has been created.
type cloudAccState struct {
	Created bool `json:"created"`
}

type cloudAWSAccountModel struct {
	AccountID              types.String                  `tfsdk:"account_id"`
	OrganizationID         types.String                  `tfsdk:"organization_id"`
	TargetOUs              types.List                    `tfsdk:"target_ous"`
	IsOrgManagementAccount types.Bool                    `tfsdk:"is_organization_management_account"`
	AccountType            types.String                  `tfsdk:"account_type"`
	DeploymentMethod       types.String                  `tfsdk:"deployment_method"`
	AssetInventory         *assetInventoryOptions        `tfsdk:"asset_inventory"`
	RealtimeVisibility     *realtimeVisibilityOptions    `tfsdk:"realtime_visibility"`
	IDP                    *idpOptions                   `tfsdk:"idp"`
	SensorManagement       *sensorManagementOptions      `tfsdk:"sensor_management"`
	DSPM                   *dspmOptions                  `tfsdk:"dspm"`
	VulnerabilityScanning  *vulnerabilityScanningOptions `tfsdk:"vulnerability_scanning"`
	ResourceNamePrefix     types.String                  `tfsdk:"resource_name_prefix"`
	ResourceNameSuffix     types.String                  `tfsdk:"resource_name_suffix"`
	// Computed
	ExternalID                    types.String `tfsdk:"external_id"`
	IntermediateRoleArn           types.String `tfsdk:"intermediate_role_arn"`
	IamRoleArn                    types.String `tfsdk:"iam_role_arn"`
	IamRoleName                   types.String `tfsdk:"iam_role_name"`
	EventbusName                  types.String `tfsdk:"eventbus_name"`
	EventbusArn                   types.String `tfsdk:"eventbus_arn"`
	CloudTrailBucketName          types.String `tfsdk:"cloudtrail_bucket_name"`
	DspmRoleArn                   types.String `tfsdk:"dspm_role_arn"`
	DspmRoleName                  types.String `tfsdk:"dspm_role_name"`
	VulnerabilityScanningRoleArn  types.String `tfsdk:"vulnerability_scanning_role_arn"`
	VulnerabilityScanningRoleName types.String `tfsdk:"vulnerability_scanning_role_name"`
	AgentlessScanningRoleName     types.String `tfsdk:"agentless_scanning_role_name"`
	// Computed agentless scanning scanner role, and whether the agentless role names carry the resource affixes
	AgentlessScanningScannerRoleName types.String `tfsdk:"agentless_scanning_scanner_role_name"`
	AgentlessUseResourceAffixes      types.Bool   `tfsdk:"agentless_use_resource_affixes"`
}

// Ensure the implementation satisfies the expected interfaces.
var (
	_ resource.Resource                   = &cloudAWSAccountResource{}
	_ resource.ResourceWithConfigure      = &cloudAWSAccountResource{}
	_ resource.ResourceWithImportState    = &cloudAWSAccountResource{}
	_ resource.ResourceWithValidateConfig = &cloudAWSAccountResource{}
	_ resource.ResourceWithModifyPlan     = &cloudAWSAccountResource{}
)

// NewCloudAWSAccountResource a helper function to simplify the provider implementation.
func NewCloudAWSAccountResource() resource.Resource {
	return &cloudAWSAccountResource{}
}

// Metadata returns the resource type name.
func (r *cloudAWSAccountResource) Metadata(
	_ context.Context,
	req resource.MetadataRequest,
	resp *resource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_cloud_aws_account"
}

// Schema defines the schema for the resource.
func (r *cloudAWSAccountResource) Schema(
	_ context.Context,
	_ resource.SchemaRequest,
	resp *resource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: fmt.Sprintf(
			"Falcon Cloud Security --- This resource registers an AWS account or organization in Falcon Cloud Security.\n\n%s",
			scopes.GenerateScopeDescription(cloudSecurityScopes),
		),
		Attributes: map[string]schema.Attribute{
			"account_id": schema.StringAttribute{
				Required:    true,
				Description: "The AWS Account ID",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(12, 12),
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[0-9]+$`),
						"must be exactly 12 digits",
					),
				},
			},
			"organization_id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				Description:         "The AWS Organization ID (starts with 'o-'). When specified, accounts within the organization will be registered. If target_ous is empty, all accounts in the organization will be registered. The account_id must be the organization's management account ID.",
				MarkdownDescription: "The AWS Organization ID (starts with `o-`). When specified, accounts within the organization will be registered. If `target_ous` is empty, all accounts in the organization will be registered. The `account_id` must be the organization's management account ID.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.Any(
						stringvalidator.LengthAtMost(0),
						stringvalidator.All(
							stringvalidator.LengthBetween(12, 34),
							stringvalidator.RegexMatches(
								regexp.MustCompile(`^o-[a-z0-9]{10,32}$`),
								"must be in the format of o-xxxxxxxxxx",
							),
						),
					),
				},
			},
			"target_ous": schema.ListAttribute{
				Optional:    true,
				Computed:    true,
				Description: "The list of target Organizational Units",
				Default: listdefault.StaticValue(
					types.ListValueMust(types.StringType, []attr.Value{}),
				),
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(
							regexp.MustCompile(
								`^(ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|r-[0-9a-z]{4,32})$`,
							),
							"must be in the format of ou-xxxx-xxxxxxxx or r-xxxx",
						),
					),
				},
			},
			"resource_name_prefix": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				Description:         "The prefix to be added to all resource names",
				MarkdownDescription: "The prefix to be added to all resource names",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.Any(
						stringvalidator.LengthAtMost(28),
					),
				},
			},
			"resource_name_suffix": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				Description:         "The suffix to be added to all resource names",
				MarkdownDescription: "The suffix to be added to all resource names",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.Any(
						stringvalidator.LengthAtMost(28),
					),
				},
			},
			"account_type": schema.StringAttribute{
				Optional:    true,
				Default:     stringdefault.StaticString("commercial"),
				Computed:    true,
				Description: "The AWS account type. Value is 'commercial' for Commercial cloud accounts. For GovCloud environments, value can be either 'commercial' or 'gov' depending on the account type",
				Validators: []validator.String{
					stringvalidator.OneOf("commercial", "gov"),
				},
			},
			// TODO: deprecate deployment_method. The API does not allow changing this
			// value after creation, which forces awkward import/drift handling for
			// callers. Future direction: remove this attribute or replace it with a
			// read-only computed field.
			"deployment_method": schema.StringAttribute{
				Optional:    true,
				Default:     stringdefault.StaticString("terraform-native"),
				Computed:    true,
				Description: "How the account was deployed. Valid values are 'terraform-native', 'terraform-cft', and 'cft'. This value cannot be changed after the account is created.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("terraform-native", "terraform-cft", "cft"),
				},
			},
			"asset_inventory": schema.SingleNestedAttribute{
				Required: false,
				Optional: true,
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:    true,
						Description: "Enable asset inventory",
					},
					"role_name": schema.StringAttribute{
						Optional:    true,
						Description: "Custom AWS IAM role name",
						PlanModifiers: []planmodifier.String{
							stringplanmodifier.RequiresReplace(),
						},
					},
				},
				Default: objectdefault.StaticValue(
					types.ObjectValueMust(
						map[string]attr.Type{
							"enabled":   types.BoolType,
							"role_name": types.StringType,
						},
						map[string]attr.Value{
							"enabled":   types.BoolValue(true),
							"role_name": types.StringNull(),
						},
					),
				),
				PlanModifiers: []planmodifier.Object{
					objectplanmodifier.UseStateForUnknown(),
				},
			},
			"realtime_visibility": schema.SingleNestedAttribute{
				Required:    false,
				Optional:    true,
				Computed:    true,
				Description: "Configuration for real-time visibility and detection. When not specified, defaults to disabled (enabled=false) with cloudtrail_region set based on account_type (us-gov-west-1 for gov accounts, us-east-1 for commercial accounts) and use_existing_cloudtrail=true",
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:    true,
						Description: "Enable real-time visibility and detection",
					},
					"cloudtrail_region": schema.StringAttribute{
						Required:    true,
						Description: "The AWS region of the CloudTrail bucket",
					},
					"use_existing_cloudtrail": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Default:     booldefault.StaticBool(true),
						Description: "Set to true if a CloudTrail already exists",
					},
					"log_ingestion_method": schema.StringAttribute{
						Optional:    true,
						Computed:    true,
						Default:     stringdefault.StaticString("eventbridge"),
						Description: "Log ingestion method for real-time visibility. Valid values are 'eventbridge' or 's3'",
						Validators: []validator.String{
							stringvalidator.OneOf("eventbridge", "s3"),
						},
					},
					"log_ingestion_s3_bucket_name": schema.StringAttribute{
						Optional:    true,
						Description: "S3 bucket name for CloudTrail log ingestion when log_ingestion_method is 's3'. Required when using S3 method",
						Validators: []validator.String{
							stringvalidator.All(
								stringvalidator.RegexMatches(
									regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`),
									"must be 3-63 characters, contain only lowercase letters, numbers, dots, and hyphens, and start/end with alphanumeric characters",
								),
								stringvalidator.LengthAtLeast(3),
								stringvalidator.LengthAtMost(63),
							),
						},
					},
					"log_ingestion_sns_topic_arn": schema.StringAttribute{
						Optional:    true,
						Description: "SNS topic ARN for S3 CloudTrail log notifications when log_ingestion_method is 's3'. Required when using S3 method",
						Validators: []validator.String{
							stringvalidator.RegexMatches(
								regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):sns:[a-z0-9-]+:[0-9]+:[a-zA-Z0-9_-]+$`),
								"must be in the format: arn:partition:sns:region:account:topic-name",
							),
						},
					},
					"log_ingestion_s3_bucket_prefix": schema.StringAttribute{
						Optional:    true,
						Description: "Optional S3 bucket prefix (a prefix used for filter log files with the prefix present in their key) for CloudTrail logs when log_ingestion_method is 's3'",
						Validators: []validator.String{
							stringvalidator.LengthAtMost(1024),
						},
					},
					"log_ingestion_kms_key_arn": schema.StringAttribute{
						Optional:    true,
						Description: "Optional KMS key ARN for S3 bucket encryption when log_ingestion_method is 's3'",
						Validators: []validator.String{
							stringvalidator.RegexMatches(
								regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):kms:[a-z0-9-]+:[0-9]+:key/[a-f0-9-]+$`),
								"must be in the format: arn:partition:kms:region:account:key/key-id",
							),
						},
					},
					"regions": schema.ListAttribute{
						Optional:    true,
						Description: "List of AWS regions for Real-Time Visibility and Detection. If not specified, defaults to all regions",
						ElementType: types.StringType,
						Validators: []validator.List{
							listvalidator.SizeAtLeast(1),
							AWSRegionsOrAllListValidator(),
						},
					},
					"ingest_readonly_events": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Default:     booldefault.StaticBool(false),
						Description: "Also ingest read-only CloudTrail management events, which are excluded by default. Requires enabled = true and log_ingestion_method = 'eventbridge'. Read-only events can add significant volume",
					},
				},
				Default: objectdefault.StaticValue(
					types.ObjectValueMust(
						map[string]attr.Type{
							"enabled":                        types.BoolType,
							"cloudtrail_region":              types.StringType,
							"use_existing_cloudtrail":        types.BoolType,
							"log_ingestion_method":           types.StringType,
							"log_ingestion_s3_bucket_name":   types.StringType,
							"log_ingestion_sns_topic_arn":    types.StringType,
							"log_ingestion_s3_bucket_prefix": types.StringType,
							"log_ingestion_kms_key_arn":      types.StringType,
							"regions":                        types.ListType{ElemType: types.StringType},
							"ingest_readonly_events":         types.BoolType,
						},
						map[string]attr.Value{
							"enabled":                        types.BoolValue(false),
							"cloudtrail_region":              types.StringNull(),
							"use_existing_cloudtrail":        types.BoolValue(true),
							"log_ingestion_method":           types.StringValue("eventbridge"),
							"log_ingestion_s3_bucket_name":   types.StringNull(),
							"log_ingestion_sns_topic_arn":    types.StringNull(),
							"log_ingestion_s3_bucket_prefix": types.StringNull(),
							"log_ingestion_kms_key_arn":      types.StringNull(),
							"regions":                        types.ListNull(types.StringType),
							"ingest_readonly_events":         types.BoolValue(false),
						},
					),
				),
				PlanModifiers: []planmodifier.Object{
					CloudtrailRegionDefault(),
				},
			},
			"idp": schema.SingleNestedAttribute{
				Required: false,
				Computed: true,
				Optional: true,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:    true,
						Description: "Enable Identity Protection",
						PlanModifiers: []planmodifier.Bool{
							boolplanmodifier.UseStateForUnknown(),
						},
					},
					"status": schema.StringAttribute{
						Computed:    true,
						Description: "Current status of the Identity Protection integration",
						PlanModifiers: []planmodifier.String{
							stringplanmodifier.UseStateForUnknown(),
						},
						DeprecationMessage: "This attribute is deprecated and will be removed in a future version. Use the 'enabled' attribute instead, which provides the same information about the Identity Protection integration state.",
					},
				},
				Default: objectdefault.StaticValue(
					types.ObjectValueMust(
						map[string]attr.Type{
							"enabled": types.BoolType,
							"status":  types.StringType,
						},
						map[string]attr.Value{
							"enabled": types.BoolValue(false),
							"status":  types.StringValue("configured"),
						},
					),
				),
				PlanModifiers: []planmodifier.Object{
					objectplanmodifier.UseStateForUnknown(),
				},
			},
			"sensor_management": schema.SingleNestedAttribute{
				Required: false,
				Optional: true,
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:    true,
						Description: "Enable 1-click sensor deployment",
						PlanModifiers: []planmodifier.Bool{
							boolplanmodifier.UseStateForUnknown(),
						},
					},
				},
				Default: objectdefault.StaticValue(
					types.ObjectValueMust(
						map[string]attr.Type{
							"enabled": types.BoolType,
						},
						map[string]attr.Value{
							"enabled": types.BoolValue(false),
						},
					),
				),
				PlanModifiers: []planmodifier.Object{
					objectplanmodifier.UseStateForUnknown(),
				},
			},
			"dspm": schema.SingleNestedAttribute{
				Required: false,
				Optional: true,
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:    true,
						Description: "Enable Data Security Posture Management",
						PlanModifiers: []planmodifier.Bool{
							boolplanmodifier.UseStateForUnknown(),
						},
					},
					"role_name": schema.StringAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Custom AWS IAM role name for Data Security Posture Management. When not set, CrowdStrike assigns the role name: enabling DSPM or Vulnerability Scanning on a registration that had neither generates a name from the resource name prefix/suffix, otherwise the stored name is kept, including a previously configured one.",
						Validators: []validator.String{
							validators.StringNotWhitespace(),
						},
						PlanModifiers: []planmodifier.String{
							dspmRoleStateModifier(),
						},
					},
				},
				Default: objectdefault.StaticValue(
					types.ObjectValueMust(
						map[string]attr.Type{
							"enabled":   types.BoolType,
							"role_name": types.StringType,
						},
						map[string]attr.Value{
							"enabled":   types.BoolValue(false),
							"role_name": types.StringNull(),
						},
					),
				),
			},
			"vulnerability_scanning": schema.SingleNestedAttribute{
				Required: false,
				Optional: true,
				Computed: true,
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:    true,
						Description: "Enable Vulnerability Scanning",
						PlanModifiers: []planmodifier.Bool{
							boolplanmodifier.UseStateForUnknown(),
						},
					},
					"role_name": schema.StringAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Custom AWS IAM role name for Vulnerability Scanning. When not set, CrowdStrike assigns the role name: enabling DSPM or Vulnerability Scanning on a registration that had neither generates a name from the resource name prefix/suffix, otherwise the stored name is kept, including a previously configured one.",
						Validators: []validator.String{
							validators.StringNotWhitespace(),
						},
						PlanModifiers: []planmodifier.String{
							vulnScanningRoleStateModifier(),
						},
					},
				},
				Default: objectdefault.StaticValue(
					types.ObjectValueMust(
						map[string]attr.Type{
							"enabled":   types.BoolType,
							"role_name": types.StringType,
						},
						map[string]attr.Value{
							"enabled":   types.BoolValue(false),
							"role_name": types.StringNull(),
						},
					),
				),
			},
			// Computed values
			"is_organization_management_account": schema.BoolAttribute{
				Computed:    true,
				Description: "Indicates whether this is the management account (formerly known as the root account) of an AWS Organization",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"external_id": schema.StringAttribute{
				Computed:    true,
				Description: "The external ID used to assume the AWS IAM role",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"intermediate_role_arn": schema.StringAttribute{
				Computed:    true,
				Description: "The ARN of the intermediate role used to assume the AWS IAM role",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"iam_role_arn": schema.StringAttribute{
				Computed:    true,
				Description: "The ARN of the AWS IAM role used to access this AWS account",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"iam_role_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the AWS IAM role used to access this AWS account",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"eventbus_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the Amazon EventBridge used by CrowdStrike to forward messages",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"eventbus_arn": schema.StringAttribute{
				Computed:    true,
				Description: "The ARN of the Amazon EventBridge used by CrowdStrike to forward messages",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"cloudtrail_bucket_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the CloudTrail S3 bucket used for real-time visibility",
			},
			"dspm_role_arn": schema.StringAttribute{
				Computed:    true,
				Description: "The ARN of the IAM role to be used by CrowdStrike Data Security Posture Management",
				PlanModifiers: []planmodifier.String{
					dspmRoleStateModifier(),
				},
			},
			"dspm_role_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the IAM role to be used by CrowdStrike Data Security Posture Management",
				PlanModifiers: []planmodifier.String{
					dspmRoleStateModifier(),
				},
			},
			"vulnerability_scanning_role_arn": schema.StringAttribute{
				Computed:    true,
				Description: "The ARN of the IAM role to be used by CrowdStrike Vulnerability Scanning",
				PlanModifiers: []planmodifier.String{
					vulnScanningRoleStateModifier(),
				},
			},
			"vulnerability_scanning_role_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the IAM role to be used by CrowdStrike Vulnerability Scanning",
				PlanModifiers: []planmodifier.String{
					vulnScanningRoleStateModifier(),
				},
			},
			"agentless_scanning_role_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the IAM role to be used by CrowdStrike Agentless Scanning (DSPM/Vulnerability scanning). If both are configured, the DSPM role takes precedence.",
				PlanModifiers: []planmodifier.String{
					agentlessScanningRoleStateModifier(),
				},
			},
			"agentless_scanning_scanner_role_name": schema.StringAttribute{
				Computed:    true,
				Description: "The name of the IAM role to be used by the CrowdStrike Agentless Scanning (DSPM/Vulnerability scanning) scanners. Empty when CrowdStrike doesn't assign the scanner role name. If both are configured, the DSPM role takes precedence.",
				PlanModifiers: []planmodifier.String{
					agentlessScanningRoleStateModifier(),
				},
			},
			"agentless_use_resource_affixes": schema.BoolAttribute{
				Computed:    true,
				Description: "Whether the Agentless Scanning (DSPM/Vulnerability scanning) resource names of this registration carry the resource name prefix/suffix. CrowdStrike sets it for registrations that enable DSPM or Vulnerability Scanning for the first time, and rebuilds the role names when the prefix/suffix changes.",
				PlanModifiers: []planmodifier.Bool{
					agentlessScanningRoleStateModifier(),
				},
			},
		},
	}
}

// buildProductsFromModel converts Terraform model to CloudAwsRegistration Products array.
func (r *cloudAWSAccountResource) buildProductsFromModel(model cloudAWSAccountModel) []*models.RestAccountProductRequestExtV1 {
	var products []*models.RestAccountProductRequestExtV1

	// Build CSPM product with features
	// "iom" (Identity Operations Management / Asset Inventory) is always enabled
	cspmFeatures := []string{"iom"}

	if model.RealtimeVisibility != nil && model.RealtimeVisibility.Enabled.ValueBool() {
		cspmFeatures = append(cspmFeatures, "ioa")
	}
	if model.SensorManagement != nil && model.SensorManagement.Enabled.ValueBool() {
		cspmFeatures = append(cspmFeatures, "sensormgmt")
	}
	if model.DSPM != nil && model.DSPM.Enabled.ValueBool() {
		cspmFeatures = append(cspmFeatures, "dspm")
	}
	if model.VulnerabilityScanning != nil && model.VulnerabilityScanning.Enabled.ValueBool() {
		cspmFeatures = append(cspmFeatures, "vulnerability_scanning")
	}

	cspmProduct := "cspm"
	products = append(products, &models.RestAccountProductRequestExtV1{
		Product:  &cspmProduct,
		Features: cspmFeatures,
	})

	// Add IDP product if enabled
	if model.IDP != nil && model.IDP.Enabled.ValueBool() {
		idpProduct := "idp"
		products = append(products, &models.RestAccountProductRequestExtV1{
			Product:  &idpProduct,
			Features: []string{"default"},
		})
	}

	return products
}

// ModifyPlan runs after all attribute plan modifiers and defaults have been applied.
// It marks cloudtrail_bucket_name as unknown when cloudtrail_region changes so
// Terraform re-reads the value from the backend.
func (r *cloudAWSAccountResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Do nothing on create or destroy.
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}

	var state, plan cloudAWSAccountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if state.RealtimeVisibility == nil || plan.RealtimeVisibility == nil {
		return
	}

	if plan.RealtimeVisibility.CloudTrailRegion.IsUnknown() {
		resp.Plan.SetAttribute(ctx, path.Root("cloudtrail_bucket_name"), types.StringUnknown())
		return
	}

	if state.RealtimeVisibility.CloudTrailRegion.ValueString() != plan.RealtimeVisibility.CloudTrailRegion.ValueString() {
		resp.Plan.SetAttribute(ctx, path.Root("cloudtrail_bucket_name"), types.StringUnknown())
		return
	}

	resp.Plan.SetAttribute(ctx, path.Root("cloudtrail_bucket_name"), state.CloudTrailBucketName)
}

// Create creates the resource and sets the initial Terraform state.
func (r *cloudAWSAccountResource) Create(
	ctx context.Context,
	req resource.CreateRequest,
	resp *resource.CreateResponse,
) {
	var plan cloudAWSAccountModel

	diags := req.Plan.Get(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	cloudAccount, diags := r.createCloudAccount(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Info(ctx, "cloud account created", map[string]interface{}{"account": cloudAccount})

	resp.Diagnostics.Append(plan.wrap(ctx, cloudAccount)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Set IDP status to "configured" for backwards compatibility.
	// This field is deprecated and will be removed in a future version.
	plan.IDP.Status = types.StringValue("configured")

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// updateFeatureStatesFromProducts updates model feature states from CloudAwsRegistration Products.
func updateFeatureStatesFromProducts(_ context.Context, model *cloudAWSAccountModel, products []*models.DomainProductFeatures, cloudAccount *models.DomainCloudAWSAccountV1) {
	// Initialize feature states
	cspmFeatures := make(map[string]bool)
	if model.IDP != nil {
		model.IDP.Enabled = types.BoolValue(false)
	}

	// Parse products and features
	for _, product := range products {
		if product == nil || product.Product == nil {
			continue
		}

		switch *product.Product {
		case "cspm":
			for _, feature := range product.Features {
				cspmFeatures[feature] = true
			}
		case "idp":
			if model.IDP != nil {
				model.IDP.Enabled = types.BoolValue(true)
				model.IDP.Status = types.StringValue("configured")
			}
		}
	}

	// Update AssetInventory (iom feature)
	if model.AssetInventory != nil {
		model.AssetInventory.Enabled = types.BoolValue(cspmFeatures["iom"])
	}

	// Update RealtimeVisibility (IOA feature)
	if model.RealtimeVisibility != nil {
		model.RealtimeVisibility.Enabled = types.BoolValue(cspmFeatures["ioa"])
		if cloudAccount.ResourceMetadata != nil && cloudAccount.ResourceMetadata.AwsCloudtrailRegion != "" {
			model.RealtimeVisibility.CloudTrailRegion = types.StringValue(cloudAccount.ResourceMetadata.AwsCloudtrailRegion)
		}
		model.RealtimeVisibility.UseExistingCloudTrail = types.BoolValue(cloudAccount.UseExistingCloudtrail)
	}

	// Update SensorManagement (sensormgmt feature)
	if model.SensorManagement != nil {
		model.SensorManagement.Enabled = types.BoolValue(cspmFeatures["sensormgmt"])
	}

	// Update DSPM (dspm feature)
	if model.DSPM != nil {
		model.DSPM.Enabled = types.BoolValue(cspmFeatures["dspm"])
	}

	// Update VulnerabilityScanning (vulnerability_scanning feature)
	if model.VulnerabilityScanning != nil {
		model.VulnerabilityScanning.Enabled = types.BoolValue(cspmFeatures["vulnerability_scanning"])
	}
}

// createCloudAccount creates a new Cloud AWS account from the resource model.
func (r *cloudAWSAccountResource) createCloudAccount(
	ctx context.Context,
	model cloudAWSAccountModel,
) (*models.DomainCloudAWSAccountV1, diag.Diagnostics) {
	var diags diag.Diagnostics
	var targetOUs []string
	if model.OrganizationID.ValueString() != "" {
		diags.Append(model.TargetOUs.ElementsAs(ctx, &targetOUs, false)...)
		if diags.HasError() {
			return nil, diags
		}
	}

	createAccount := models.RestCloudAWSAccountCreateExtV1{
		AccountID:          model.AccountID.ValueString(),
		OrganizationID:     model.OrganizationID.ValueString(),
		TargetOus:          targetOUs,
		IsMaster:           model.OrganizationID.ValueString() != "",
		AccountType:        model.AccountType.ValueString(),
		DeploymentMethod:   model.DeploymentMethod.ValueString(),
		ResourceNamePrefix: model.ResourceNamePrefix.ValueString(),
		ResourceNameSuffix: model.ResourceNameSuffix.ValueString(),
	}

	// Set IAM role ARN if asset inventory custom role is provided
	if model.AssetInventory != nil && model.AssetInventory.RoleName.ValueString() != "" {
		partition := "aws"
		if model.AccountType.ValueString() == "gov" {
			partition = "aws-us-gov"
		}
		roleArn := fmt.Sprintf(
			"arn:%s:iam::%s:role/%s",
			partition,
			model.AccountID.ValueString(),
			model.AssetInventory.RoleName.ValueString(),
		)
		createAccount.IamRoleArn = roleArn
	}

	// Add DSPM role name if specified
	if model.DSPM != nil && model.DSPM.RoleName.ValueString() != "" {
		createAccount.DspmRole = model.DSPM.RoleName.ValueString()
	}

	// Add vulnerability scanning role name if specified
	if model.VulnerabilityScanning != nil && model.VulnerabilityScanning.RoleName.ValueString() != "" {
		createAccount.VulnerabilityScanningRole = model.VulnerabilityScanning.RoleName.ValueString()
	}

	// Add realtime visibility configuration
	if model.RealtimeVisibility != nil {
		createAccount.CloudtrailRegion = model.RealtimeVisibility.CloudTrailRegion.ValueString()
		useExistingCloudtrail := model.RealtimeVisibility.UseExistingCloudTrail.ValueBool()
		createAccount.UseExistingCloudtrail = &useExistingCloudtrail
		createAccount.LogIngestionMethod = model.RealtimeVisibility.LogIngestionMethod.ValueString()

		if !model.RealtimeVisibility.LogIngestionS3BucketName.IsNull() {
			createAccount.S3LogIngestionBucketName = model.RealtimeVisibility.LogIngestionS3BucketName.ValueString()
		}
		if !model.RealtimeVisibility.LogIngestionS3BucketPrefix.IsNull() {
			createAccount.S3LogIngestionBucketPrefix = model.RealtimeVisibility.LogIngestionS3BucketPrefix.ValueString()
		}
		if !model.RealtimeVisibility.LogIngestionKmsKeyArn.IsNull() {
			createAccount.S3LogIngestionKmsKeyArn = model.RealtimeVisibility.LogIngestionKmsKeyArn.ValueString()
		}
		if !model.RealtimeVisibility.LogIngestionSnsTopicArn.IsNull() {
			createAccount.S3LogIngestionSnsTopicArn = model.RealtimeVisibility.LogIngestionSnsTopicArn.ValueString()
		}
		createAccount.IngestReadonlyEvents = ingestReadOnlyEventsRequest(model.RealtimeVisibility)
	}

	// Add RTVD regions
	rtvdRegions := []string{}
	if model.RealtimeVisibility != nil && utils.IsKnown(model.RealtimeVisibility.Regions) {
		diags.Append(model.RealtimeVisibility.Regions.ElementsAs(ctx, &rtvdRegions, false)...)
		if diags.HasError() {
			return nil, diags
		}
	}
	createAccount.IoaRegions = rtvdRegions

	// Build products array with features (V1 model uses Products, not individual boolean flags)
	createAccount.Products = r.buildProductsFromModel(model)

	// Set CspEvents if RealtimeVisibility or IDP is enabled (NOT for AssetInventory)
	if (model.RealtimeVisibility != nil && model.RealtimeVisibility.Enabled.ValueBool()) ||
		(model.IDP != nil && model.IDP.Enabled.ValueBool()) {
		createAccount.CspEvents = true
	}

	res, status, err := r.client.CloudAwsRegistration.CloudRegistrationAwsCreateAccount(
		&cloud_aws_registration.CloudRegistrationAwsCreateAccountParams{
			Context: ctx,
			Body: &models.RestAWSAccountCreateRequestExtv1{
				Resources: []*models.RestCloudAWSAccountCreateExtV1{
					&createAccount,
				},
			},
		},
	)
	if err != nil {
		if _, ok := err.(*cloud_aws_registration.CloudRegistrationAwsCreateAccountForbidden); ok {
			diags.Append(tferrors.NewForbiddenError(tferrors.Create, cloudSecurityScopes))
			return nil, diags
		}
		diags.Append(tferrors.NewOperationError(tferrors.Create, err))
		return nil, diags
	}
	if status != nil {
		diags.Append(tferrors.NewOperationError(tferrors.Create, status))
		return nil, diags
	}

	if res == nil || res.Payload == nil || len(res.Payload.Resources) == 0 {
		diags.Append(tferrors.NewEmptyResponseError(tferrors.Create))
		return nil, diags
	}

	return res.Payload.Resources[0], diags
}

// Read refreshes the Terraform state with the latest data.
//
//nolint:gocyclo
func (r *cloudAWSAccountResource) Read(
	ctx context.Context,
	req resource.ReadRequest,
	resp *resource.ReadResponse,
) {
	isImport, diags := privatestate.IsImportRead(ctx, req, resp)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	cloudAccState := cloudAccState{
		Created: true,
	}

	var state cloudAWSAccountModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if state.AccountID.ValueString() == "" {
		return
	}

	cloudAccount, found, diags := r.getCloudAccount(ctx, state.AccountID.ValueString())
	if tferrors.HasNotFoundError(diags) {
		tflog.Warn(
			ctx,
			fmt.Sprintf("cloud account %s not found, removing from state", state.AccountID),
		)
		resp.State.RemoveResource(ctx)
		return
	}

	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	if !found {
		tflog.Warn(
			ctx,
			fmt.Sprintf("cloud account %s not found, removing from state", state.AccountID),
		)
		resp.State.RemoveResource(ctx)
		return
	}

	// imports should use the org id from the API since state will be nil.
	if isImport {
		state.OrganizationID = types.StringValue(cloudAccount.OrganizationID)
	}

	resp.Diagnostics.Append(state.wrap(ctx, cloudAccount)...)
	if resp.Diagnostics.HasError() {
		return
	}

	state.ResourceNamePrefix = types.StringValue(cloudAccount.ResourceNamePrefix)
	state.ResourceNameSuffix = types.StringValue(cloudAccount.ResourceNameSuffix)

	cloudAccPrivateState, err := json.Marshal(cloudAccState)
	if err != nil {
		resp.Diagnostics.AddError("Unable to marshal private account state in read", err.Error())
	}

	resp.Diagnostics.Append(resp.Private.SetKey(ctx, cloudStateKey, cloudAccPrivateState)...)

	// Set refreshed state
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *cloudAWSAccountResource) getCloudAccount(
	ctx context.Context,
	accountID string,
) (*models.DomainCloudAWSAccountV1, bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	res, status, err := r.client.CloudAwsRegistration.CloudRegistrationAwsGetAccounts(
		&cloud_aws_registration.CloudRegistrationAwsGetAccountsParams{
			Context: ctx,
			Ids:     []string{accountID},
		},
	)
	if err != nil {
		if _, ok := err.(*cloud_aws_registration.CloudRegistrationAwsGetAccountsForbidden); ok {
			diags.Append(tferrors.NewForbiddenError(tferrors.Read, cloudSecurityScopes))
			return nil, false, diags
		}
		diags.Append(tferrors.NewOperationError(tferrors.Read, err))
		return nil, false, diags
	}
	if status != nil {
		diags.Append(tferrors.NewNotFoundError(
			fmt.Sprintf("Cloud Registration AWS account %s not found: %s", accountID, status.Error()),
		))
		return nil, false, diags
	}

	if len(res.Payload.Resources) == 0 {
		diags.Append(tferrors.NewEmptyResponseError(tferrors.Read))
		return nil, false, diags
	}

	return res.Payload.Resources[0], true, diags
}

func (m *cloudAWSAccountModel) wrap(ctx context.Context, cloudAccount *models.DomainCloudAWSAccountV1) diag.Diagnostics {
	var diags diag.Diagnostics

	if cloudAccount == nil {
		diags.AddError(
			"Invalid cloud account data",
			"Cloud account response is nil",
		)
		return diags
	}

	// Set basic account information
	m.AccountID = types.StringValue(cloudAccount.AccountID)
	m.AccountType = types.StringValue(cloudAccount.AccountType)

	// Initialize TargetOUs to empty list by default
	m.TargetOUs = types.ListValueMust(types.StringType, []attr.Value{})

	// Handle organization information
	if cloudAccount.OrganizationID != "" {
		m.OrganizationID = types.StringValue(cloudAccount.OrganizationID)
		m.IsOrgManagementAccount = types.BoolValue(cloudAccount.IsMaster)

		if cloudAccount.IsMaster && len(cloudAccount.TargetOus) > 0 {
			targetOUs, diagsLocal := types.ListValueFrom(ctx, types.StringType, cloudAccount.TargetOus)
			if diagsLocal.HasError() {
				diags.Append(diagsLocal...)
				return diags
			}
			m.TargetOUs = targetOUs
		}
	} else {
		// For non-organizational accounts, this should always be false
		m.IsOrgManagementAccount = types.BoolValue(false)
	}

	m.ExternalID = types.StringValue(cloudAccount.ResourceMetadata.ExternalID)
	m.IntermediateRoleArn = types.StringValue(cloudAccount.ResourceMetadata.IntermediateRoleArn)
	m.IamRoleArn = types.StringValue(cloudAccount.ResourceMetadata.IamRoleArn)
	m.IamRoleName = types.StringValue(getRoleNameFromArn(cloudAccount.ResourceMetadata.IamRoleArn))
	m.EventbusName = types.StringValue(cloudAccount.ResourceMetadata.EventbusName)
	m.EventbusArn = types.StringValue(cloudAccount.ResourceMetadata.AwsEventbusArn)
	m.CloudTrailBucketName = types.StringValue(cloudAccount.ResourceMetadata.AwsCloudtrailBucketName)

	settings := newSettingsConfig(ctx, cloudAccount.Settings, &diags)
	if diags.HasError() {
		return diags
	}

	m.DeploymentMethod = settings.DeploymentMethod
	if m.DeploymentMethod.IsNull() {
		m.DeploymentMethod = types.StringValue("terraform-native")
	}

	partition := "aws"
	if cloudAccount.AccountType == "gov" {
		partition = "aws-us-gov"
	}

	var dspmRoleArn string
	dspmRoleNameFromSettings := settings.DSPMRoleName.ValueString()
	dspmRoleName := getRoleNameFromArn(dspmRoleNameFromSettings)
	if strings.HasPrefix(dspmRoleNameFromSettings, "arn:") {
		dspmRoleArn = dspmRoleNameFromSettings
	} else if dspmRoleName != "" {
		hostAccountID := settings.DSPMHostAccountID.ValueString()
		if hostAccountID == "" {
			hostAccountID = cloudAccount.AccountID
		}
		dspmRoleArn = fmt.Sprintf("arn:%s:iam::%s:role/%s", partition, hostAccountID, dspmRoleName)
	}
	m.DspmRoleName = types.StringValue(dspmRoleName)
	m.DspmRoleArn = types.StringValue(dspmRoleArn)
	if m.DSPM != nil {
		m.DSPM.RoleName = types.StringValue(dspmRoleName)
	}

	var vulnScanningRoleArn string
	vulnScanningRoleNameFromSettings := settings.VulnerabilityScanningRoleName.ValueString()
	vulnScanningRoleName := getRoleNameFromArn(vulnScanningRoleNameFromSettings)
	if strings.HasPrefix(vulnScanningRoleNameFromSettings, "arn:") {
		vulnScanningRoleArn = vulnScanningRoleNameFromSettings
	} else if vulnScanningRoleName != "" {
		hostAccountID := settings.VulnerabilityScanningHostAccountID.ValueString()
		if hostAccountID == "" {
			hostAccountID = cloudAccount.AccountID
		}
		vulnScanningRoleArn = fmt.Sprintf("arn:%s:iam::%s:role/%s", partition, hostAccountID, vulnScanningRoleName)
	}
	m.VulnerabilityScanningRoleName = types.StringValue(vulnScanningRoleName)
	m.VulnerabilityScanningRoleArn = types.StringValue(vulnScanningRoleArn)
	if m.VulnerabilityScanning != nil {
		m.VulnerabilityScanning.RoleName = types.StringValue(vulnScanningRoleName)
	}

	updateFeatureStatesFromProducts(ctx, m, cloudAccount.Products, cloudAccount)

	// The DSPM roles take precedence, unless only vulnerability scanning is enabled.
	agentlessScanningRoleName := dspmRoleName
	agentlessScanningScannerRoleName := getRoleNameFromArn(settings.DSPMScannerRoleName.ValueString())
	if m.DSPM != nil && m.VulnerabilityScanning != nil {
		if !m.DSPM.Enabled.ValueBool() && m.VulnerabilityScanning.Enabled.ValueBool() {
			agentlessScanningRoleName = vulnScanningRoleName
			agentlessScanningScannerRoleName = getRoleNameFromArn(settings.VulnerabilityScanningScannerRoleName.ValueString())
		}
	}
	m.AgentlessScanningRoleName = types.StringValue(agentlessScanningRoleName)
	m.AgentlessScanningScannerRoleName = types.StringValue(agentlessScanningScannerRoleName)
	m.AgentlessUseResourceAffixes = types.BoolValue(settings.AgentlessUseResourceAffixes.ValueBool())

	if m.RealtimeVisibility != nil {
		m.RealtimeVisibility.Regions = settings.RTVDRegions
		if !settings.LogIngestionMethod.IsNull() {
			m.RealtimeVisibility.LogIngestionMethod = settings.LogIngestionMethod
		}
		m.RealtimeVisibility.LogIngestionS3BucketName = settings.LogIngestionS3BucketName
		m.RealtimeVisibility.LogIngestionSnsTopicArn = settings.LogIngestionSnsTopicArn
		m.RealtimeVisibility.LogIngestionS3BucketPrefix = settings.LogIngestionS3BucketPrefix
		m.RealtimeVisibility.LogIngestionKmsKeyArn = settings.LogIngestionKmsKeyArn
		m.RealtimeVisibility.IngestReadOnlyEvents = settings.IngestReadOnlyEvents
	}

	return diags
}

// ingestReadOnlyEventsRequest returns the ingest_readonly_events value to send on create and patch.
// A known value is always sent, so that false opts out: on patch, an absent value keeps the stored setting.
func ingestReadOnlyEventsRequest(rtv *realtimeVisibilityOptions) *bool {
	if rtv == nil || !utils.IsKnown(rtv.IngestReadOnlyEvents) {
		return nil
	}
	return rtv.IngestReadOnlyEvents.ValueBoolPointer()
}

// validateIngestReadOnlyEvents rejects ingest_readonly_events = true in a configuration that the API rejects:
// it needs real-time visibility enabled and the eventbridge log ingestion method.
func validateIngestReadOnlyEvents(rtv *realtimeVisibilityOptions, diags *diag.Diagnostics) {
	if rtv == nil || !utils.IsKnown(rtv.IngestReadOnlyEvents) || !rtv.IngestReadOnlyEvents.ValueBool() {
		return
	}
	attrPath := path.Root("realtime_visibility").AtName("ingest_readonly_events")
	if utils.IsKnown(rtv.Enabled) && !rtv.Enabled.ValueBool() {
		diags.AddAttributeError(attrPath, "Invalid configuration",
			"ingest_readonly_events requires realtime_visibility.enabled = true")
	}
	if utils.IsKnown(rtv.LogIngestionMethod) && rtv.LogIngestionMethod.ValueString() != "eventbridge" {
		diags.AddAttributeError(attrPath, "Invalid configuration",
			"ingest_readonly_events requires log_ingestion_method = 'eventbridge'")
	}
}

// Update updates the resource and sets the updated Terraform state on success.
func (r *cloudAWSAccountResource) Update(
	ctx context.Context,
	req resource.UpdateRequest,
	resp *resource.UpdateResponse,
) {
	// Retrieve values from plan
	var plan cloudAWSAccountModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	var config cloudAWSAccountModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Update Cloud Registration account (replacing both CSPM and Cloud calls)
	cloudAccount, diags := r.updateCloudAccount(ctx, plan, config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(plan.wrap(ctx, cloudAccount)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// buildUpdateProducts builds enabled and disabled products from the plan state.
func buildUpdateProducts(model cloudAWSAccountModel) ([]*models.RestAccountProductRequestExtV1, []*models.RestAccountProductRequestExtV1) {
	var enabledFeatures, disabledFeatures []string

	// Asset Inventory (iom) - always enabled in CSPM
	enabledFeatures = append(enabledFeatures, "iom")

	// Realtime Visibility (ioa)
	if model.RealtimeVisibility != nil && model.RealtimeVisibility.Enabled.ValueBool() {
		enabledFeatures = append(enabledFeatures, "ioa")
	} else {
		disabledFeatures = append(disabledFeatures, "ioa")
	}

	// Sensor Management (sensormgmt)
	if model.SensorManagement != nil && model.SensorManagement.Enabled.ValueBool() {
		enabledFeatures = append(enabledFeatures, "sensormgmt")
	} else {
		disabledFeatures = append(disabledFeatures, "sensormgmt")
	}

	// DSPM (dspm)
	if model.DSPM != nil && model.DSPM.Enabled.ValueBool() {
		enabledFeatures = append(enabledFeatures, "dspm")
	} else {
		disabledFeatures = append(disabledFeatures, "dspm")
	}

	// Vulnerability Scanning (vulnerability_scanning)
	if model.VulnerabilityScanning != nil && model.VulnerabilityScanning.Enabled.ValueBool() {
		enabledFeatures = append(enabledFeatures, "vulnerability_scanning")
	} else {
		disabledFeatures = append(disabledFeatures, "vulnerability_scanning")
	}

	// Build products array for CSPM
	var enabledProducts, disabledProducts []*models.RestAccountProductRequestExtV1
	if len(enabledFeatures) > 0 {
		cspmProduct := "cspm"
		enabledProducts = append(enabledProducts, &models.RestAccountProductRequestExtV1{
			Product:  &cspmProduct,
			Features: enabledFeatures,
		})
	}
	if len(disabledFeatures) > 0 {
		cspmProduct := "cspm"
		disabledProducts = append(disabledProducts, &models.RestAccountProductRequestExtV1{
			Product:  &cspmProduct,
			Features: disabledFeatures,
		})
	}

	// IDP product - handle separately
	if model.IDP != nil && model.IDP.Enabled.ValueBool() {
		idpProduct := "idp"
		enabledProducts = append(enabledProducts, &models.RestAccountProductRequestExtV1{
			Product:  &idpProduct,
			Features: []string{"default"},
		})
	} else {
		// Disable IDP if it was configured but now disabled
		idpProduct := "idp"
		disabledProducts = append(disabledProducts, &models.RestAccountProductRequestExtV1{
			Product:  &idpProduct,
			Features: []string{"default"},
		})
	}

	return enabledProducts, disabledProducts
}

// buildPatchAccount constructs the patch request body from the model state.
// The config tells which values the user set.
func buildPatchAccount(
	ctx context.Context,
	model cloudAWSAccountModel,
	config cloudAWSAccountModel,
) (*models.RestAWSAccountPatchExtV1, diag.Diagnostics) {
	var diags diag.Diagnostics
	var targetOUs []string
	if model.OrganizationID.ValueString() != "" {
		diags.Append(model.TargetOUs.ElementsAs(ctx, &targetOUs, false)...)
		if diags.HasError() {
			return nil, diags
		}
	}

	patchAccount := models.RestAWSAccountPatchExtV1{
		AccountID:          model.AccountID.ValueStringPointer(),
		ResourceNamePrefix: model.ResourceNamePrefix.ValueString(),
		ResourceNameSuffix: model.ResourceNameSuffix.ValueString(),
		TargetOus:          targetOUs,
	}

	// Send the DSPM and vulnerability scanning roles only when the user set them:
	// otherwise CrowdStrike keeps the stored roles, or assigns new ones.
	if model.DSPM != nil && config.DSPM != nil && !config.DSPM.RoleName.IsNull() {
		patchAccount.DspmRole = model.DSPM.RoleName.ValueString()
	}

	if model.VulnerabilityScanning != nil && config.VulnerabilityScanning != nil && !config.VulnerabilityScanning.RoleName.IsNull() {
		patchAccount.VulnerabilityScanningRole = model.VulnerabilityScanning.RoleName.ValueString()
	}

	if model.RealtimeVisibility != nil {
		patchAccount.CloudtrailRegion = model.RealtimeVisibility.CloudTrailRegion.ValueString()
		useExistingCloudtrail := model.RealtimeVisibility.UseExistingCloudTrail.ValueBool()
		patchAccount.UseExistingCloudtrail = &useExistingCloudtrail
		patchAccount.LogIngestionMethod = model.RealtimeVisibility.LogIngestionMethod.ValueString()
		patchAccount.S3LogIngestionBucketName = model.RealtimeVisibility.LogIngestionS3BucketName.ValueString()
		patchAccount.S3LogIngestionBucketPrefix = model.RealtimeVisibility.LogIngestionS3BucketPrefix.ValueString()
		patchAccount.S3LogIngestionKmsKeyArn = model.RealtimeVisibility.LogIngestionKmsKeyArn.ValueString()
		patchAccount.S3LogIngestionSnsTopicArn = model.RealtimeVisibility.LogIngestionSnsTopicArn.ValueString()
		patchAccount.IngestReadonlyEvents = ingestReadOnlyEventsRequest(model.RealtimeVisibility)
	}

	// Add RTVD regions
	rtvdRegions := []string{}
	if model.RealtimeVisibility != nil && utils.IsKnown(model.RealtimeVisibility.Regions) {
		diags.Append(model.RealtimeVisibility.Regions.ElementsAs(ctx, &rtvdRegions, false)...)
		if diags.HasError() {
			return nil, diags
		}
	}
	patchAccount.IoaRegions = rtvdRegions

	// Build products from plan state
	enabledProducts, disabledProducts := buildUpdateProducts(model)
	patchAccount.Products = enabledProducts
	patchAccount.DisableProducts = disabledProducts

	// Set CspEvents if RealtimeVisibility or IDP is enabled (NOT for AssetInventory)
	if (model.RealtimeVisibility != nil && model.RealtimeVisibility.Enabled.ValueBool()) ||
		(model.IDP != nil && model.IDP.Enabled.ValueBool()) {
		patchAccount.CspEvents = true
	}

	return &patchAccount, diags
}

func (r *cloudAWSAccountResource) updateCloudAccount(
	ctx context.Context,
	model cloudAWSAccountModel,
	config cloudAWSAccountModel,
) (*models.DomainCloudAWSAccountV1, diag.Diagnostics) {
	var diags diag.Diagnostics

	patchAccount, patchDiags := buildPatchAccount(ctx, model, config)
	diags.Append(patchDiags...)
	if diags.HasError() {
		return nil, diags
	}

	res, status, err := r.client.CloudAwsRegistration.CloudRegistrationAwsUpdateAccount(
		&cloud_aws_registration.CloudRegistrationAwsUpdateAccountParams{
			Context: ctx,
			Body: &models.RestAWSAccountPatchRequestExtV1{
				Resources: []*models.RestAWSAccountPatchExtV1{
					patchAccount,
				},
			},
		},
	)
	if err != nil {
		if _, ok := err.(*cloud_aws_registration.CloudRegistrationAwsUpdateAccountForbidden); ok {
			diags.Append(tferrors.NewForbiddenError(tferrors.Update, cloudSecurityScopes))
			return nil, diags
		}
		diags.Append(tferrors.NewOperationError(tferrors.Update, err))
		return nil, diags
	}
	if status != nil {
		diags.Append(tferrors.NewOperationError(tferrors.Update, status))
		return nil, diags
	}

	if len(res.Payload.Resources) == 0 {
		diags.Append(tferrors.NewEmptyResponseError(tferrors.Update))
		return nil, diags
	}
	return res.Payload.Resources[0], diags
}

// Delete deletes the resource and removes the Terraform state on success.
func (r *cloudAWSAccountResource) Delete(
	ctx context.Context,
	req resource.DeleteRequest,
	resp *resource.DeleteResponse,
) {
	var state cloudAWSAccountModel
	diags := req.State.Get(ctx, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	diags = append(diags, r.deleteCloudAccount(ctx, state)...)

	resp.Diagnostics.Append(diags...)
}

func (r *cloudAWSAccountResource) deleteCloudAccount(
	ctx context.Context,
	model cloudAWSAccountModel,
) diag.Diagnostics {
	var diags diag.Diagnostics

	// deleting a resource that does not exist.
	if model.AccountID.ValueString() == "" && model.OrganizationID.ValueString() == "" {
		return diags
	}
	params := &cloud_aws_registration.CloudRegistrationAwsDeleteAccountParams{
		Context: ctx,
	}
	tflog.Info(ctx, "deleting Cloud Registration account", map[string]interface{}{
		"account_id":                model.AccountID.ValueString(),
		"organization_id":           model.OrganizationID.ValueString(),
		"is_org_management_account": model.IsOrgManagementAccount.ValueBool(),
	})
	if model.IsOrgManagementAccount.ValueBool() {
		params.OrganizationIds = []string{model.OrganizationID.ValueString()}
	} else {
		params.Ids = []string{model.AccountID.ValueString()}
	}

	_, status, err := r.client.CloudAwsRegistration.CloudRegistrationAwsDeleteAccount(params)
	if err != nil {
		if _, ok := err.(*cloud_aws_registration.CloudRegistrationAwsDeleteAccountForbidden); ok {
			diags.Append(tferrors.NewForbiddenError(tferrors.Delete, cloudSecurityScopes))
			return diags
		}
		diags.Append(tferrors.NewOperationError(tferrors.Delete, err))
		return diags
	}
	if status != nil {
		// treating this as a 404 not found which is not an error when deleting
		return diags
	}
	return diags
}

// Configure adds the provider configured client to the resource.
func (r *cloudAWSAccountResource) Configure(
	ctx context.Context,
	req resource.ConfigureRequest,
	resp *resource.ConfigureResponse,
) {
	if req.ProviderData == nil {
		return
	}

	config, ok := req.ProviderData.(config.ProviderConfig)

	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf(
				"Expected config.ProviderConfig, got: %T. Please report this issue to the provider developers.",
				req.ProviderData,
			),
		)

		return
	}

	r.client = config.Client
}

// ImportState implements the logic to support resource imports.
func (r *cloudAWSAccountResource) ImportState(
	ctx context.Context,
	req resource.ImportStateRequest,
	resp *resource.ImportStateResponse,
) {
	resp.Diagnostics.Append(privatestate.MarkPrivateStateForImport(ctx, resp)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// set default values to prevent import errors
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("asset_inventory"), &assetInventoryOptions{
		Enabled:  types.BoolValue(true),
		RoleName: types.StringNull(),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("realtime_visibility"), &realtimeVisibilityOptions{
		Enabled:                    types.BoolValue(false),
		CloudTrailRegion:           types.StringNull(),
		UseExistingCloudTrail:      types.BoolValue(true),
		LogIngestionMethod:         types.StringValue("eventbridge"),
		LogIngestionS3BucketName:   types.StringNull(),
		LogIngestionSnsTopicArn:    types.StringNull(),
		LogIngestionS3BucketPrefix: types.StringNull(),
		LogIngestionKmsKeyArn:      types.StringNull(),
		Regions:                    types.ListNull(types.StringType),
		IngestReadOnlyEvents:       types.BoolValue(false),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("idp"), &idpOptions{
		Enabled: types.BoolValue(false),
		Status:  types.StringValue("configured"),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("sensor_management"), &sensorManagementOptions{
		Enabled: types.BoolValue(false),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("dspm"), &dspmOptions{
		Enabled:  types.BoolValue(false),
		RoleName: types.StringNull(),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("vulnerability_scanning"), &vulnerabilityScanningOptions{
		Enabled:  types.BoolValue(false),
		RoleName: types.StringNull(),
	})...)
	if resp.Diagnostics.HasError() {
		return
	}

	resource.ImportStatePassthroughID(ctx, path.Root("account_id"), req, resp)
}

// ValidateConfig runs during validate, plan, and apply
// validate resource is configured as expected.
func (r *cloudAWSAccountResource) ValidateConfig(
	ctx context.Context,
	req resource.ValidateConfigRequest,
	resp *resource.ValidateConfigResponse,
) {
	var config cloudAWSAccountModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Validate S3 log ingestion requirements
	if config.RealtimeVisibility != nil && utils.IsKnown(config.RealtimeVisibility.LogIngestionMethod) {
		method := config.RealtimeVisibility.LogIngestionMethod.ValueString()

		if method == "s3" {
			if config.RealtimeVisibility.LogIngestionS3BucketName.IsNull() {
				resp.Diagnostics.AddAttributeError(
					path.Root("realtime_visibility").AtName("log_ingestion_s3_bucket_name"),
					"Missing required field",
					"log_ingestion_s3_bucket_name is required when log_ingestion_method is 's3'",
				)
			}

			if config.RealtimeVisibility.LogIngestionSnsTopicArn.IsNull() {
				resp.Diagnostics.AddAttributeError(
					path.Root("realtime_visibility").AtName("log_ingestion_sns_topic_arn"),
					"Missing required field",
					"log_ingestion_sns_topic_arn is required when log_ingestion_method is 's3'",
				)
			}
		}
	}

	validateIngestReadOnlyEvents(config.RealtimeVisibility, &resp.Diagnostics)

	// Validate DSPM and vulnerability scanning role name consistency
	if config.DSPM != nil && config.DSPM.Enabled.ValueBool() && config.VulnerabilityScanning != nil && config.VulnerabilityScanning.Enabled.ValueBool() {
		// Unset role names are both assigned by CrowdStrike; a set one would give each feature its own role.
		if config.DSPM.RoleName.IsUnknown() || config.VulnerabilityScanning.RoleName.IsUnknown() {
			return
		}

		dspmRole := config.DSPM.RoleName.ValueString()
		vulnRole := config.VulnerabilityScanning.RoleName.ValueString()

		if dspmRole != vulnRole {
			resp.Diagnostics.AddError(
				"Role Name Mismatch",
				fmt.Sprintf("When both DSPM and Vulnerability Scanning are enabled role names must be identical. DSPM role: '%s', Vulnerability Scanning role: '%s'", dspmRole, vulnRole),
			)
		}
	}
}
