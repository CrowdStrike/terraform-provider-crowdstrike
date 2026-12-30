package dataprotection

import (
	"context"
	"fmt"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/data_protection_configuration"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/config"
	fwvalidators "github.com/crowdstrike/terraform-provider-crowdstrike/internal/framework/validators"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/scopes"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/tferrors"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/utils"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

var (
	_ datasource.DataSource              = &dataProtectionSensitivityLabelDataSource{}
	_ datasource.DataSourceWithConfigure = &dataProtectionSensitivityLabelDataSource{}
)

var sensitivityLabelDataSourceRequiredScopes = []scopes.Scope{
	{Name: "Data Protection", Read: true},
}

func NewDataProtectionSensitivityLabelDataSource() datasource.DataSource {
	return &dataProtectionSensitivityLabelDataSource{}
}

type dataProtectionSensitivityLabelDataSource struct {
	client *client.CrowdStrikeAPISpecification
}

func (d *dataProtectionSensitivityLabelDataSource) Metadata(
	_ context.Context,
	req datasource.MetadataRequest,
	resp *datasource.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_data_protection_sensitivity_label"
}

func (d *dataProtectionSensitivityLabelDataSource) Configure(
	_ context.Context,
	req datasource.ConfigureRequest,
	resp *datasource.ConfigureResponse,
) {
	if req.ProviderData == nil {
		return
	}

	providerConfig, ok := req.ProviderData.(config.ProviderConfig)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected config.ProviderConfig, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	d.client = providerConfig.Client
}

func (d *dataProtectionSensitivityLabelDataSource) Schema(
	_ context.Context,
	_ datasource.SchemaRequest,
	resp *datasource.SchemaResponse,
) {
	resp.Schema = schema.Schema{
		MarkdownDescription: utils.MarkdownDescription(
			"Data Protection",
			"Looks up an existing Falcon Data Protection sensitivity label by ID.",
			sensitivityLabelDataSourceRequiredScopes,
		),
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Required:    true,
				Description: "Unique identifier of the sensitivity label.",
				Validators:  []validator.String{fwvalidators.StringNotWhitespace()},
			},
			"cid": schema.StringAttribute{
				Computed:    true,
				Description: "CID that owns the sensitivity label.",
			},
			"name": schema.StringAttribute{
				Computed:    true,
				Description: "Name of the sensitivity label.",
			},
			"external_id": schema.StringAttribute{
				Computed:    true,
				Description: "External identifier for the label in the upstream provider.",
			},
			"label_provider": schema.StringAttribute{
				Computed:    true,
				Description: "Source system that provides the sensitivity label.",
			},
			"plugins_configuration_id": schema.StringAttribute{
				Computed:    true,
				Description: "Identifier of the plugin configuration for the provider connector.",
			},
			"co_authoring": schema.BoolAttribute{
				Computed:    true,
				Description: "Whether co-authoring is enabled for the sensitivity label.",
			},
			"synced": schema.BoolAttribute{
				Computed:    true,
				Description: "Whether the label is synced from an upstream provider.",
			},
			"created_at": schema.StringAttribute{
				Computed:    true,
				Description: "Timestamp when the sensitivity label was created.",
			},
			"last_updated": schema.StringAttribute{
				Computed:    true,
				Description: "Timestamp when the sensitivity label was last updated.",
			},
		},
	}
}

func (d *dataProtectionSensitivityLabelDataSource) Read(
	ctx context.Context,
	req datasource.ReadRequest,
	resp *datasource.ReadResponse,
) {
	var data dataProtectionSensitivityLabelResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	id := data.ID.ValueString()
	notFoundDetail := fmt.Sprintf("No sensitivity label found with ID %q.", id)
	params := data_protection_configuration.NewEntitiesSensitivityLabelGetV2Params().
		WithContext(ctx).
		WithIds([]string{id})
	res, err := d.client.DataProtectionConfiguration.EntitiesSensitivityLabelGetV2(params)
	if err != nil {
		resp.Diagnostics.Append(tferrors.NewDiagnosticFromAPIError(
			tferrors.Read, err, sensitivityLabelDataSourceRequiredScopes, tferrors.WithNotFoundDetail(notFoundDetail),
		))
		return
	}

	if res == nil || res.Payload == nil {
		resp.Diagnostics.Append(tferrors.NewEmptyResponseError(tferrors.Read))
		return
	}

	if tferrors.HasNotFoundPayloadError(res.Payload.Errors) {
		resp.Diagnostics.Append(tferrors.NewNotFoundError(notFoundDetail))
		return
	}

	if diagnostic := tferrors.NewDiagnosticFromPayloadErrors(tferrors.Read, res.Payload.Errors); diagnostic != nil {
		resp.Diagnostics.Append(diagnostic)
		return
	}

	for _, label := range res.Payload.Resources {
		if label != nil && label.ID != nil && *label.ID == id && (label.Deleted == nil || !*label.Deleted) {
			data.wrap(*label)
			resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
			return
		}
	}

	resp.Diagnostics.Append(tferrors.NewNotFoundError(notFoundDetail))
}
