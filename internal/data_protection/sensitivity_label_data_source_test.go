package dataprotection

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/config"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/tferrors"
	openapiclient "github.com/go-openapi/runtime/client"
	"github.com/go-openapi/strfmt"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSensitivityLabelDataSourceRead(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	const created = "2026-01-02T03:04:05.000Z"
	const updated = "2026-02-03T04:05:06.000Z"

	tests := []struct {
		name       string
		status     int
		body       string
		want       *dataProtectionSensitivityLabelResourceModel
		wantError  string
		wantDetail string
	}{
		{
			name:   "match",
			status: http.StatusOK,
			body: `{"resources":[{"id":"` + id + `","cid":"test-cid","display_name":"Confidential",
				"external_id":"external-label","label_provider":"microsoft","plugins_configuration_id":"test-plugin",
				"co_authoring":false,"synced":true,"created":"` + created + `","last_updated":"` + updated + `"}]}`,
			want: &dataProtectionSensitivityLabelResourceModel{
				ID:                     types.StringValue(id),
				CID:                    types.StringValue("test-cid"),
				Name:                   types.StringValue("Confidential"),
				ExternalID:             types.StringValue("external-label"),
				LabelProvider:          types.StringValue("microsoft"),
				PluginsConfigurationID: types.StringValue("test-plugin"),
				CoAuthoring:            types.BoolValue(false),
				Synced:                 types.BoolValue(true),
				CreatedAt:              types.StringValue(created),
				LastUpdated:            types.StringValue(updated),
			},
		},
		{
			name:   "unpopulated optional fields",
			status: http.StatusOK,
			body:   `{"resources":[{"id":"` + id + `","display_name":"Confidential"}]}`,
			want: &dataProtectionSensitivityLabelResourceModel{
				ID:   types.StringValue(id),
				Name: types.StringValue("Confidential"),
			},
		},
		{
			name:      "empty results",
			status:    http.StatusOK,
			body:      `{"resources":[]}`,
			wantError: tferrors.NotFoundErrorSummary,
		},
		{
			name:      "deleted label",
			status:    http.StatusOK,
			body:      `{"resources":[{"id":"` + id + `","deleted":true}]}`,
			wantError: tferrors.NotFoundErrorSummary,
		},
		{
			name:      "different ID",
			status:    http.StatusOK,
			body:      `{"resources":[null,{"id":"other-label"}]}`,
			wantError: tferrors.NotFoundErrorSummary,
		},
		{
			name:      "HTTP not found",
			status:    http.StatusNotFound,
			body:      `{"errors":[{"code":404,"message":"not found"}]}`,
			wantError: tferrors.NotFoundErrorSummary,
		},
		{
			name:      "not found in payload",
			status:    http.StatusOK,
			body:      `{"resources":[],"errors":[{"code":404,"message":"not found"}]}`,
			wantError: tferrors.NotFoundErrorSummary,
		},
		{
			name:       "other payload error",
			status:     http.StatusOK,
			body:       `{"resources":[],"errors":[{"code":500,"message":"label lookup failed"}]}`,
			wantError:  "Failed to read",
			wantDetail: "label lookup failed",
		},
		{
			name:       "forbidden",
			status:     http.StatusForbidden,
			body:       `{"errors":[{"code":403,"message":"forbidden"}]}`,
			wantError:  "Failed to read: 403 Forbidden",
			wantDetail: "Data Protection",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/data-protection/entities/labels/v2", r.URL.Path)
				assert.Equal(t, []string{id}, r.URL.Query()["ids"])
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}))
			t.Cleanup(server.Close)

			transport := openapiclient.NewWithClient(strings.TrimPrefix(server.URL, "http://"), "/", []string{"http"}, server.Client())
			dataSource := NewDataProtectionSensitivityLabelDataSource()
			configurable, ok := dataSource.(datasource.DataSourceWithConfigure)
			require.True(t, ok, "data source must accept the provider configuration")
			var configured datasource.ConfigureResponse
			configurable.Configure(ctx, datasource.ConfigureRequest{
				ProviderData: config.ProviderConfig{Client: client.New(transport, strfmt.Default)},
			}, &configured)
			require.Empty(t, configured.Diagnostics)

			var schemaResp datasource.SchemaResponse
			dataSource.Schema(ctx, datasource.SchemaRequest{}, &schemaResp)
			sch := schemaResp.Schema
			state := tfsdk.State{
				Schema: sch,
				Raw:    tftypes.NewValue(sch.Type().TerraformType(ctx), nil),
			}
			require.Empty(t, state.Set(ctx, &dataProtectionSensitivityLabelResourceModel{ID: types.StringValue(id)}))
			resp := datasource.ReadResponse{State: state}

			dataSource.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: sch, Raw: state.Raw}}, &resp)
			if tt.wantError != "" {
				require.True(t, resp.Diagnostics.HasError())
				require.Len(t, resp.Diagnostics, 1)
				assert.Equal(t, tt.wantError, resp.Diagnostics[0].Summary())
				if tt.wantError == tferrors.NotFoundErrorSummary {
					assert.Contains(t, resp.Diagnostics[0].Detail(), id)
				}
				if tt.wantDetail != "" {
					assert.Contains(t, resp.Diagnostics[0].Detail(), tt.wantDetail)
				}
				return
			}

			require.Empty(t, resp.Diagnostics)
			var result dataProtectionSensitivityLabelResourceModel
			require.Empty(t, resp.State.Get(ctx, &result))
			assert.Equal(t, *tt.want, result)
		})
	}
}
