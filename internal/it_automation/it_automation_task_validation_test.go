package itautomation

import (
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestItAutomationTaskAdditionalFileIDValidation(t *testing.T) {
	ctx := t.Context()
	var schemaResp resource.SchemaResponse
	NewItAutomationTaskResource().Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	if schemaResp.Diagnostics.HasError() {
		t.Fatalf("load resource schema: %v", schemaResp.Diagnostics)
	}
	attribute, ok := schemaResp.Schema.Attributes["additional_file_ids"].(schema.SetAttribute)
	if !ok {
		t.Fatal("additional_file_ids must be a set attribute")
	}

	const fileID = "0123456789abcdef0123456789abcdef"
	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{name: "plain file ID", id: fileID},
		{name: "compound file ID", id: fileID + "_" + fileID},
		{name: "unsupported length", id: strings.Repeat("a", 33), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := validator.SetRequest{
				Path: path.Root("additional_file_ids"),
				ConfigValue: types.SetValueMust(types.StringType, []attr.Value{
					types.StringValue(tt.id),
				}),
			}
			var resp validator.SetResponse
			for _, v := range attribute.Validators {
				v.ValidateSet(t.Context(), req, &resp)
			}
			if resp.Diagnostics.HasError() != tt.wantErr {
				t.Fatalf("validating %d-character ID: want error %t, got %v", len(tt.id), tt.wantErr, resp.Diagnostics)
			}
		})
	}
}
