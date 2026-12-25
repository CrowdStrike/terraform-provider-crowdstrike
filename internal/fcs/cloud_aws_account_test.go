package fcs_test

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/acctest"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/fcs"
	"github.com/crowdstrike/terraform-provider-crowdstrike/internal/utils"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkacctest "github.com/hashicorp/terraform-plugin-testing/helper/acctest"
)

const (
	testDSPMRoleName                  = "dspm-role"
	testVulnRoleName                  = "vuln-role"
	testAgentlessScanningRole         = "agentless-scanning-shared-role"
	crowdstrikeAWSAccountResourceType = "crowdstrike_cloud_aws_account"
)

// Updated configuration with changed OUs.
func testAccCloudAwsAccountConfig_updateOUs(account, organization_id string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id                         = "%s"
  organization_id                    = "%s"
  target_ous                         = ["ou-abcd-defghijk", "ou-wxyz-12345678", "r-abcd"]
  account_type                       = "commercial"
}
`, account, organization_id)
}

// Basic configuration.
func testAccCloudAwsAccountConfig_basic(account, organization_id string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id                         = "%s"
  organization_id                    = "%s"
  target_ous                         = ["ou-abcd-defghijk", "r-abcd"]
  account_type                       = "commercial"
}
`, account, organization_id)
}

// Updated configuration with multiple products.
func testAccCloudAwsAccountConfig_update(account, organization_id string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id                         = "%s"
  organization_id                    = "%s"
  target_ous                         = ["ou-abcd-defghijk", "r-abcd"]
  account_type                       = "commercial"
  asset_inventory = {
    enabled   = true
  }
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
  }
  idp = {
    enabled = true
  }
  sensor_management = {
    enabled = true
  }
  dspm = {
    enabled = true
    role_name = "mydspmrole"
  }
}
`, account, organization_id)
}

// Minimal configuration with only required attributes.
func testAccCloudAwsAccountConfig_minimal(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
    account_id                         = "%s"
}
`, account)
}

func testAccCloudAwsAccountConfig_vulnerabilityScanning(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  vulnerability_scanning = {
    enabled   = true
    role_name = "%s"
  }
}
`, account, testVulnRoleName)
}

func testAccCloudAwsAccountConfig_withRegions(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
    regions     = ["us-east-1", "us-west-2"]
  }
  dspm = {
    enabled       = true
  }
  vulnerability_scanning = {
    enabled                          = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_updateRegions(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
    regions     = ["us-east-1", "us-west-2", "eu-central-1"]
  }
  dspm = {
    enabled       = true
  }
  vulnerability_scanning = {
    enabled       = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_withoutRegions(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
  }
  dspm = {
    enabled = true
  }
  vulnerability_scanning = {
    enabled = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_vulnerabilityScanningNoRoleName(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  vulnerability_scanning = {
    enabled   = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_bothDSPMAndVulnScanning(account, roleName string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  dspm = {
    enabled   = true
    role_name = "%s"
  }
  vulnerability_scanning = {
    enabled   = true
    role_name = "%s"
  }
}
`, account, roleName, roleName)
}

func testAccCloudAwsAccountConfig_roleMismatch(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  dspm = {
    enabled   = true
    role_name = "%s"
  }
  vulnerability_scanning = {
    enabled   = true
    role_name = "%s"
  }
}
`, account, testDSPMRoleName, testVulnRoleName)
}

func testAccCloudAwsAccountConfig_dspmOnly(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  dspm = {
    enabled   = true
    role_name = "%s"
  }
}
`, account, testDSPMRoleName)
}

func testAccCloudAwsAccountConfig_bothDSPMAndVulnEnabledNoRoles(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  dspm = {
    enabled = true
  }
  vulnerability_scanning = {
    enabled = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_withEmptyRegions(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
    regions     = []
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_withSingleRegion(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  dspm = {
    enabled = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_DSPMCustomRoleVulnDefaultRoleConfig(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  dspm = {
    enabled   = true
    role_name = "%s"
  }
  vulnerability_scanning = {
    enabled = true
  }
}
`, account, testDSPMRoleName)
}

func TestAccCloudAwsAccountResource(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	orgID := fmt.Sprintf("o-tfacctest%s", strings.ToLower(sdkacctest.RandStringFromCharSet(3, sdkacctest.CharSetAlphaNum)))
	t.Logf("Using account_id=%s, organization_id=%s", accountID, orgID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Create and Read testing
			{
				Config: testAccCloudAwsAccountConfig_basic(accountID, orgID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "organization_id", orgID),
					resource.TestCheckResourceAttr(
						fullResourceName,
						"is_organization_management_account",
						"true",
					),
					resource.TestCheckResourceAttr(fullResourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.#", "2"),
					// Computed fields should exist
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
					// Without DSPM/Vulnerability scanning, CrowdStrike stores the legacy role names and no scanner role
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", ""),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "false"),
				),
			},
			// Import testing
			{
				ResourceName:                         fullResourceName,
				ImportState:                          true,
				ImportStateId:                        accountID,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "account_id",
			},
			// Update testing
			{
				Config: testAccCloudAwsAccountConfig_update(accountID, orgID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "organization_id", orgID),
					resource.TestCheckResourceAttr(
						fullResourceName,
						"is_organization_management_account",
						"true",
					),
					resource.TestCheckResourceAttr(fullResourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.#", "2"),
					// Computed fields should exist
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.role_name", "mydspmrole"),
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", "mydspmrole"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", "mydspmrole"),
				),
			},
			// Test minimal configuration
			{
				Config: testAccCloudAwsAccountConfig_minimal(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(
						fullResourceName,
						"is_organization_management_account",
						"false",
					),
					resource.TestCheckResourceAttr(fullResourceName, "account_type", "commercial"),
					// Computed fields should exist
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
					// Without DSPM/Vulnerability scanning, CrowdStrike stores the legacy role names and no scanner role
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", ""),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "false"),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResource_UpdateTargetOUs(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	orgID := fmt.Sprintf("o-tfacctest%s", strings.ToLower(sdkacctest.RandStringFromCharSet(3, sdkacctest.CharSetAlphaNum)))
	t.Logf("Using account_id=%s, organization_id=%s", accountID, orgID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Create with initial OUs
			{
				Config: testAccCloudAwsAccountConfig_basic(accountID, orgID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "organization_id", orgID),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.#", "2"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.0", "ou-abcd-defghijk"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.1", "r-abcd"),
				),
			},
			// Update OUs (add a new OU)
			{
				Config: testAccCloudAwsAccountConfig_updateOUs(accountID, orgID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "organization_id", orgID),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.#", "3"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.0", "ou-abcd-defghijk"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.1", "ou-wxyz-12345678"),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.2", "r-abcd"),
				),
			},
			// Revert back to original OUs
			{
				Config: testAccCloudAwsAccountConfig_basic(accountID, orgID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "organization_id", orgID),
					resource.TestCheckResourceAttr(fullResourceName, "target_ous.#", "2"),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceMinimal(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Test minimal configuration
			{
				Config: testAccCloudAwsAccountConfig_minimal(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(
						fullResourceName,
						"is_organization_management_account",
						"false",
					),
					resource.TestCheckResourceAttr(fullResourceName, "account_type", "commercial"),
					// Computed fields should exist
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
					// Without DSPM/Vulnerability scanning, CrowdStrike stores the legacy role names and no scanner role
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", ""),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "false"),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceVulnerabilityScanning(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_vulnerabilityScanning(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.role_name", testVulnRoleName),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning_role_name", testVulnRoleName),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", testVulnRoleName),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceVulnerabilityScanningNoRoleName(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_vulnerabilityScanningNoRoleName(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "agentless_scanning_role_name"),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceBothDSPMAndVulnScanning(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_bothDSPMAndVulnScanning(accountID, testAgentlessScanningRole),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.role_name", testAgentlessScanningRole),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.role_name", testAgentlessScanningRole),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", testAgentlessScanningRole),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceRoleMismatchValidation(t *testing.T) {
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config:      testAccCloudAwsAccountConfig_roleMismatch(accountID),
				ExpectError: regexp.MustCompile("Role Name Mismatch"),
			},
			// An empty role name isn't sent to the API, so it can't be planned
			{
				Config:      testAccCloudAwsAccountConfig_bothDSPMAndVulnScanning(accountID, " "),
				ExpectError: regexp.MustCompile("must not be empty or contain only whitespace"),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceAgentlessRoleUpdates(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Start with DSPM only
			{
				Config: testAccCloudAwsAccountConfig_dspmOnly(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.role_name", testDSPMRoleName),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
					// Computed fields
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", testDSPMRoleName),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", testDSPMRoleName),
				),
			},
			// Update to add vulnerability scanning (same role)
			{
				Config: testAccCloudAwsAccountConfig_bothDSPMAndVulnScanning(accountID, testDSPMRoleName),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.role_name", testDSPMRoleName),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.role_name", testDSPMRoleName),
					// Computed fields
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", testDSPMRoleName),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning_role_name", testDSPMRoleName),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", testDSPMRoleName),
				),
			},
			// Update to different roles (should fail validation)
			{
				Config:      testAccCloudAwsAccountConfig_roleMismatch(accountID),
				ExpectError: regexp.MustCompile("Role Name Mismatch"),
			},
			// Update to remove DSPM (vuln scanning takes over)
			{
				Config: testAccCloudAwsAccountConfig_vulnerabilityScanning(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.role_name", testVulnRoleName),
					// Computed fields
					// The DSPM role isn't sent without a role_name, so CrowdStrike keeps the stored one
					resource.TestCheckResourceAttrSet(fullResourceName, "dspm_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm_role_name", testDSPMRoleName),
					resource.TestCheckResourceAttrSet(fullResourceName, "vulnerability_scanning_role_arn"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning_role_name", testVulnRoleName),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", testVulnRoleName),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceBothEnabledDefaultRoles(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_bothDSPMAndVulnEnabledNoRoles(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					// Both should use default roles - no validation error expected
					resource.TestCheckResourceAttrSet(fullResourceName, "agentless_scanning_role_name"),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceMixedRoleConfiguration(t *testing.T) {
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config:      testAccCloudAwsAccountConfig_DSPMCustomRoleVulnDefaultRoleConfig(accountID),
				ExpectError: regexp.MustCompile("Role Name Mismatch"),
			},
		},
	})
}

// TestAccCloudAWSAccount_RealtimeVisibility tests commercial account realtime_visibility configurations.
func TestAccCloudAWSAccount_RealtimeVisibility(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibilityOmitted(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "false"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
			},
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, false, "us-east-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "false"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
			},
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, true, "us-east-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
					resource.TestCheckResourceAttrSet(resourceName, "eventbus_arn"),
				),
			},
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, true, "us-west-2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-west-2"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
					resource.TestCheckResourceAttrSet(resourceName, "eventbus_arn"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
			},
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibilityOmitted(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "false"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
					resource.TestCheckResourceAttrSet(resourceName, "eventbus_arn"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
			},
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, true, "eu-west-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "eu-west-1"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
					resource.TestCheckResourceAttrSet(resourceName, "eventbus_arn"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
			},
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, false, "us-east-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "account_type", "commercial"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "false"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
					resource.TestCheckResourceAttrSet(resourceName, "eventbus_arn"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
			},
			{
				ResourceName:                         resourceName,
				ImportState:                          true,
				ImportStateId:                        accountID,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "account_id",
			},
		},
	})
}

func testAccCloudAWSAccountConfigRealtimeVisibility(accountID string, enabled bool, cloudtrailRegion string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id   = %[1]q
  realtime_visibility = {
    enabled                 = %[2]t
    cloudtrail_region       = %[3]q
    use_existing_cloudtrail = true
  }
}
`, accountID, enabled, cloudtrailRegion)
}

func testAccCloudAWSAccountConfigRealtimeVisibilityOmitted(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = %[1]q
}
`, accountID)
}

// TestAccCloudAWSAccount_CloudTrailBucketNameUpdatesOnRegionChange validates that
// cloudtrail_bucket_name is re-read from the backend when cloudtrail_region changes,
// rather than preserving the stale state value.
func TestAccCloudAWSAccount_CloudTrailBucketNameUpdatesOnRegionChange(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	bucketNameChanges := statecheck.CompareValue(compare.ValuesDiffer())

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Step 1: Enable realtime visibility in us-east-1, capture bucket name.
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, true, "us-east-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
				ConfigStateChecks: []statecheck.StateCheck{
					bucketNameChanges.AddStateValue(resourceName, tfjsonpath.New("cloudtrail_bucket_name")),
				},
			},
			// Step 2: Change region to us-west-2. The bucket name should be re-read
			// from the backend (not stale from step 1).
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, true, "us-west-2"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue(resourceName, tfjsonpath.New("cloudtrail_bucket_name")),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-west-2"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
				ConfigStateChecks: []statecheck.StateCheck{
					bucketNameChanges.AddStateValue(resourceName, tfjsonpath.New("cloudtrail_bucket_name")),
				},
			},
			// Step 3: Change region again to eu-west-1 to confirm continued refresh.
			{
				Config: testAccCloudAWSAccountConfigRealtimeVisibility(accountID, true, "eu-west-1"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectUnknownValue(resourceName, tfjsonpath.New("cloudtrail_bucket_name")),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "eu-west-1"),
					resource.TestCheckResourceAttrSet(resourceName, "cloudtrail_bucket_name"),
				),
				ConfigStateChecks: []statecheck.StateCheck{
					bucketNameChanges.AddStateValue(resourceName, tfjsonpath.New("cloudtrail_bucket_name")),
				},
			},
		},
	})
}

// TestAccCloudAWSAccount_UseExistingCloudTrailDefaultsTrue validates that
// use_existing_cloudtrail defaults to true when not explicitly set, and that
// the value is preserved across updates (e.g. region changes).
func TestAccCloudAWSAccount_UseExistingCloudTrailDefaultsTrue(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Step 1: Create with use_existing_cloudtrail omitted — should default to true.
			{
				Config: testAccCloudAWSAccountConfigDefaultUseExistingCloudTrail(accountID, "us-east-1"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
				),
			},
			// Step 2: Change region while keeping use_existing_cloudtrail omitted.
			// This verifies the default persists across updates.
			{
				Config: testAccCloudAWSAccountConfigDefaultUseExistingCloudTrail(accountID, "us-west-2"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-west-2"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
				),
			},
		},
	})
}

// TestAccCloudAWSAccount_UseExistingCloudTrailToggle validates that
// use_existing_cloudtrail can be toggled from true to false via update.
func TestAccCloudAWSAccount_UseExistingCloudTrailToggle(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Step 1: Create with use_existing_cloudtrail = true.
			{
				Config: testAccCloudAWSAccountConfigUseExistingCloudTrail(accountID, "us-east-1", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
				),
			},
			// Step 2: Toggle to use_existing_cloudtrail = false.
			{
				Config: testAccCloudAWSAccountConfigUseExistingCloudTrail(accountID, "us-east-1", false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "false"),
				),
			},
			// Step 3: Toggle back to use_existing_cloudtrail = true.
			{
				Config: testAccCloudAWSAccountConfigUseExistingCloudTrail(accountID, "us-east-1", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.use_existing_cloudtrail", "true"),
				),
			},
		},
	})
}

func testAccCloudAWSAccountConfigUseExistingCloudTrail(accountID, cloudtrailRegion string, useExistingCloudtrail bool) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id   = %[1]q
  realtime_visibility = {
    enabled                 = true
    cloudtrail_region       = %[2]q
    use_existing_cloudtrail = %[3]t
  }
}
`, accountID, cloudtrailRegion, useExistingCloudtrail)
}

func testAccCloudAWSAccountConfigDefaultUseExistingCloudTrail(accountID, cloudtrailRegion string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id   = %[1]q
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = %[2]q
  }
}
`, accountID, cloudtrailRegion)
}

// S3 Log Ingestion test configurations.
func testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                       = true
    cloudtrail_region            = "us-east-1"
    log_ingestion_method         = "s3"
    log_ingestion_s3_bucket_name = "test-cloudtrail-logs-bucket"
    log_ingestion_sns_topic_arn  = "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_s3LogIngestionComplete(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                         = true
    cloudtrail_region              = "us-east-1"
    log_ingestion_method           = "s3"
    log_ingestion_s3_bucket_name   = "test-cloudtrail-logs-bucket"
    log_ingestion_sns_topic_arn    = "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"
    log_ingestion_s3_bucket_prefix = "cloudtrail-logs"
    log_ingestion_kms_key_arn      = "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_s3LogIngestionMissingBucket(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                      = true
    cloudtrail_region           = "us-east-1"
    log_ingestion_method        = "s3"
    log_ingestion_sns_topic_arn = "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_s3LogIngestionMissingSNS(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                       = true
    cloudtrail_region            = "us-east-1"
    log_ingestion_method         = "s3"
    log_ingestion_s3_bucket_name = "test-cloudtrail-logs-bucket"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_s3LogIngestionInvalidSNSArn(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                       = true
    cloudtrail_region            = "us-east-1"
    log_ingestion_method         = "s3"
    log_ingestion_s3_bucket_name = "test-cloudtrail-logs-bucket"
    log_ingestion_sns_topic_arn  = "invalid-arn"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_s3LogIngestionInvalidBucketName(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                       = true
    cloudtrail_region            = "us-east-1"
    log_ingestion_method         = "s3"
    log_ingestion_s3_bucket_name = "Invalid_Bucket_Name_With_Underscores"
    log_ingestion_sns_topic_arn  = "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_s3LogIngestionInvalidKMSArn(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled                       = true
    cloudtrail_region            = "us-east-1"
    log_ingestion_method         = "s3"
    log_ingestion_s3_bucket_name = "test-cloudtrail-logs-bucket"
    log_ingestion_sns_topic_arn  = "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"
    log_ingestion_kms_key_arn    = "invalid-kms-arn"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_eventBridgeLogIngestion(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled              = true
    cloudtrail_region   = "us-east-1"
    log_ingestion_method = "eventbridge"
  }
}
`, accountID)
}

func testAccCloudAwsAccountConfig_rtvdDisabled(accountID string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  realtime_visibility = {
    enabled           = false
    cloudtrail_region = "us-east-1"
  }
}
`, accountID)
}

// TestAccCloudAWSAccount_S3LogIngestion tests S3 log ingestion configurations.
func TestAccCloudAWSAccount_S3LogIngestion(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionComplete(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_prefix", "cloudtrail-logs"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_kms_key_arn", "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"),
				),
			},
			{
				ResourceName:                         resourceName,
				ImportState:                          true,
				ImportStateId:                        accountID,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "account_id",
			},
		},
	})
}

// TestAccCloudAWSAccount_S3LogIngestionValidation tests validation for S3 log ingestion.
func TestAccCloudAWSAccount_S3LogIngestionValidation(t *testing.T) {
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config:      testAccCloudAwsAccountConfig_s3LogIngestionMissingBucket(accountID),
				ExpectError: regexp.MustCompile(`Missing required field`),
			},
			{
				Config:      testAccCloudAwsAccountConfig_s3LogIngestionMissingSNS(accountID),
				ExpectError: regexp.MustCompile(`Missing required field`),
			},
			{
				Config:      testAccCloudAwsAccountConfig_s3LogIngestionInvalidSNSArn(accountID),
				ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`),
			},
			{
				Config:      testAccCloudAwsAccountConfig_s3LogIngestionInvalidBucketName(accountID),
				ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`),
			},
			{
				Config:      testAccCloudAwsAccountConfig_s3LogIngestionInvalidKMSArn(accountID),
				ExpectError: regexp.MustCompile(`Invalid Attribute Value Match`),
			},
		},
	})
}

// TestAccCloudAWSAccount_S3LogIngestionBasic tests basic S3 log ingestion functionality.
func TestAccCloudAWSAccount_S3LogIngestionBasic(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
				),
			},
		},
	})
}

// TestAccCloudAWSAccount_S3LogIngestionCreateWithOptional tests if API returns optional fields when set during CREATE.
func TestAccCloudAWSAccount_S3LogIngestionCreateWithOptional(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionComplete(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_prefix", "cloudtrail-logs"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_kms_key_arn", "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"),
				),
			},
		},
	})
}

// TestAccCloudAWSAccount_EventBridgeLogIngestion tests explicit EventBridge log ingestion.
func TestAccCloudAWSAccount_EventBridgeLogIngestion(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_eventBridgeLogIngestion(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "eventbridge"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					// S3 fields should not be set when using EventBridge
					resource.TestCheckNoResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name"),
					resource.TestCheckNoResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn"),
				),
			},
		},
	})
}

// TestAccCloudAWSAccount_LogIngestionMethodSwitching tests switching between log ingestion methods.
func TestAccCloudAWSAccount_LogIngestionMethodSwitching(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Step 1: Create with EventBridge
			{
				Config: testAccCloudAwsAccountConfig_eventBridgeLogIngestion(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "eventbridge"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
				),
			},
			// Step 2: Switch to S3 method
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
				),
			},
			// Step 3: Switch back to EventBridge
			{
				Config: testAccCloudAwsAccountConfig_eventBridgeLogIngestion(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "eventbridge"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
				),
			},
		},
	})
}

// TestAccCloudAWSAccount_S3LogIngestionExpansion tests expanding S3 configuration.
func TestAccCloudAWSAccount_S3LogIngestionExpansion(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Step 1: Create with S3 (complete configuration)
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionComplete(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_prefix", "cloudtrail-logs"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_kms_key_arn", "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012"),
				),
			},
			// Step 2: Switch to minimal S3 configuration (remove optional fields)
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
					// Optional fields should be absent/null when not specified
					resource.TestCheckNoResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_prefix"),
					resource.TestCheckNoResourceAttr(resourceName, "realtime_visibility.log_ingestion_kms_key_arn"),
				),
			},
		},
	})
}

// TestAccCloudAWSAccount_S3LogIngestionDisableRTVD tests S3 → disabled RTVD → re-enabled transitions.
func TestAccCloudAWSAccount_S3LogIngestionDisableRTVD(t *testing.T) {
	resourceName := "crowdstrike_cloud_aws_account.test"
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			// Step 1: Create with S3 log ingestion enabled.
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
				),
			},
			// Step 2: Disable RTVD entirely.
			{
				Config: testAccCloudAwsAccountConfig_rtvdDisabled(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "false"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
				),
			},
			// Step 3: Re-enable RTVD with EventBridge method.
			{
				Config: testAccCloudAwsAccountConfig_eventBridgeLogIngestion(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "eventbridge"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					// S3 fields should not be set when using EventBridge.
					resource.TestCheckNoResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name"),
					resource.TestCheckNoResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn"),
				),
			},
			// Step 4: Switch back to S3 method to test memory of previous settings.
			{
				Config: testAccCloudAwsAccountConfig_s3LogIngestionRequired(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_method", "s3"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_s3_bucket_name", "test-cloudtrail-logs-bucket"),
					resource.TestCheckResourceAttr(resourceName, "realtime_visibility.log_ingestion_sns_topic_arn", "arn:aws:sns:us-east-1:123456789012:cloudtrail-notifications"),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceRegionsValidation(t *testing.T) {
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config:      testAccCloudAwsAccountConfig_withEmptyRegions(accountID),
				ExpectError: regexp.MustCompile("list must contain at least 1 element"),
			},
			{
				Config: testAccCloudAwsAccountConfig_withSingleRegion(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(
						"crowdstrike_cloud_aws_account.test",
						"dspm.enabled",
						"true",
					),
				),
			},
		},
	})
}

func TestAccCloudAwsAccountResourceRegions(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_withRegions(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.0", "us-east-1"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.1", "us-west-2"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.#", "2"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_updateRegions(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.#", "3"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.0", "us-east-1"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.1", "us-west-2"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.2", "eu-central-1"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_withoutRegions(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.regions.#", "0"),
				),
			},
		},
	})
}

func testAccCloudAwsAccountConfig_allFeaturesEnabled(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  asset_inventory = {
    enabled = true
  }
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
  }
  idp = {
    enabled = true
  }
  sensor_management = {
    enabled = true
  }
  dspm = {
    enabled = true
  }
  vulnerability_scanning = {
    enabled = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_dspmDisabled(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  asset_inventory = {
    enabled = true
  }
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
  }
  idp = {
    enabled = true
  }
  sensor_management = {
    enabled = true
  }
  dspm = {
    enabled = false
  }
  vulnerability_scanning = {
    enabled = true
  }
}
`, account)
}

func testAccCloudAwsAccountConfig_dspmAndVulnDisabled(account string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id = "%s"
  asset_inventory = {
    enabled = true
  }
  realtime_visibility = {
    enabled           = true
    cloudtrail_region = "us-east-1"
  }
  idp = {
    enabled = true
  }
  sensor_management = {
    enabled = true
  }
  dspm = {
    enabled = false
  }
  vulnerability_scanning = {
    enabled = false
  }
}
`, account)
}

func TestAccCloudAwsAccountResource_RegressionDisableDSPMThenVulnScanning(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_allFeaturesEnabled(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "asset_inventory.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(fullResourceName, "idp.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "sensor_management.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_dspmDisabled(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "asset_inventory.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(fullResourceName, "idp.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "sensor_management.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "true"),
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_dspmAndVulnDisabled(accountID),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "account_id", accountID),
					resource.TestCheckResourceAttr(fullResourceName, "asset_inventory.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "realtime_visibility.cloudtrail_region", "us-east-1"),
					resource.TestCheckResourceAttr(fullResourceName, "idp.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "sensor_management.enabled", "true"),
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
					resource.TestCheckResourceAttrSet(fullResourceName, "external_id"),
					resource.TestCheckResourceAttrSet(fullResourceName, "intermediate_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_arn"),
					resource.TestCheckResourceAttrSet(fullResourceName, "iam_role_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_name"),
					resource.TestCheckResourceAttrSet(fullResourceName, "eventbus_arn"),
				),
			},
		},
	})
}

func TestBuildProductsFromModel(t *testing.T) {
	tests := []struct {
		name     string
		model    fcs.CloudAWSAccountModel
		expected []*models.RestAccountProductRequestExtV1
	}{
		{
			name:  "nil features defaults to asset inventory only",
			model: fcs.CloudAWSAccountModel{},
			expected: []*models.RestAccountProductRequestExtV1{
				{
					Product:  utils.Addr("cspm"),
					Features: []string{"iom"},
				},
			},
		},
		{
			name: "all features enabled",
			model: fcs.CloudAWSAccountModel{
				AssetInventory:        &fcs.AssetInventoryOptions{Enabled: types.BoolValue(true)},
				RealtimeVisibility:    &fcs.RealtimeVisibilityOptions{Enabled: types.BoolValue(true)},
				SensorManagement:      &fcs.SensorManagementOptions{Enabled: types.BoolValue(true)},
				DSPM:                  &fcs.DSPMOptions{Enabled: types.BoolValue(true)},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{Enabled: types.BoolValue(true)},
				IDP:                   &fcs.IDPOptions{Enabled: types.BoolValue(true)},
			},
			expected: []*models.RestAccountProductRequestExtV1{
				{
					Product:  utils.Addr("cspm"),
					Features: []string{"iom", "ioa", "sensormgmt", "dspm", "vulnerability_scanning"},
				},
				{
					Product:  utils.Addr("idp"),
					Features: []string{"default"},
				},
			},
		},
		{
			name: "IDP separate from cspm features",
			model: fcs.CloudAWSAccountModel{
				IDP: &fcs.IDPOptions{Enabled: types.BoolValue(true)},
			},
			expected: []*models.RestAccountProductRequestExtV1{
				{
					Product:  utils.Addr("cspm"),
					Features: []string{"iom"},
				},
				{
					Product:  utils.Addr("idp"),
					Features: []string{"default"},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fcs.CloudAWSAccountResource{}
			result := fcs.BuildProductsFromModel(r, tt.model)

			require.Equal(t, len(tt.expected), len(result))

			for i, expectedProduct := range tt.expected {
				assert.Equal(t, *expectedProduct.Product, *result[i].Product)
				assert.ElementsMatch(t, expectedProduct.Features, result[i].Features)
			}
		})
	}
}

func TestBuildPatchAccount_TargetOUs(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name           string
		model          fcs.CloudAWSAccountModel
		expectedOUs    []string
		expectedNilOUs bool
	}{
		{
			name: "org account with target OUs populates patch",
			model: fcs.CloudAWSAccountModel{
				AccountID:      types.StringValue("123456789012"),
				OrganizationID: types.StringValue("o-testorg123"),
				TargetOUs: func() types.List {
					l, _ := types.ListValueFrom(context.Background(), types.StringType, []string{"ou-abcd-12345678", "r-abcd"})
					return l
				}(),
			},
			expectedOUs: []string{"ou-abcd-12345678", "r-abcd"},
		},
		{
			name: "org account with empty OUs sends empty slice",
			model: fcs.CloudAWSAccountModel{
				AccountID:      types.StringValue("123456789012"),
				OrganizationID: types.StringValue("o-testorg123"),
				TargetOUs: func() types.List {
					l, _ := types.ListValueFrom(context.Background(), types.StringType, []string{})
					return l
				}(),
			},
			expectedOUs: []string{},
		},
		{
			name: "org account with updated OUs reflects new values",
			model: fcs.CloudAWSAccountModel{
				AccountID:      types.StringValue("123456789012"),
				OrganizationID: types.StringValue("o-testorg123"),
				TargetOUs: func() types.List {
					l, _ := types.ListValueFrom(context.Background(), types.StringType, []string{"ou-wxyz-99999999"})
					return l
				}(),
			},
			expectedOUs: []string{"ou-wxyz-99999999"},
		},
		{
			name: "standalone account without org ID does not populate OUs",
			model: fcs.CloudAWSAccountModel{
				AccountID:      types.StringValue("123456789012"),
				OrganizationID: types.StringValue(""),
				TargetOUs:      types.ListNull(types.StringType),
			},
			expectedNilOUs: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patch, diags := fcs.BuildPatchAccount(ctx, tt.model, fcs.CloudAWSAccountModel{})
			require.False(t, diags.HasError(), "unexpected diagnostics: %v", diags)
			require.NotNil(t, patch)

			if tt.expectedNilOUs {
				assert.Nil(t, patch.TargetOus)
			} else {
				assert.Equal(t, tt.expectedOUs, patch.TargetOus)
			}

			// Always verify account_id is set
			assert.Equal(t, "123456789012", *patch.AccountID)
		})
	}
}

func TestUpdateFeatureStatesFromProducts(t *testing.T) {
	tests := []struct {
		name          string
		initialModel  fcs.CloudAWSAccountModel
		products      []*models.DomainProductFeatures
		cloudAccount  *models.DomainCloudAWSAccountV1
		expectedModel fcs.CloudAWSAccountModel
	}{
		{
			name: "update from products with all features",
			initialModel: fcs.CloudAWSAccountModel{
				RealtimeVisibility:    &fcs.RealtimeVisibilityOptions{Enabled: types.BoolValue(false)},
				SensorManagement:      &fcs.SensorManagementOptions{Enabled: types.BoolValue(false)},
				DSPM:                  &fcs.DSPMOptions{Enabled: types.BoolValue(false)},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{Enabled: types.BoolValue(false)},
				IDP:                   &fcs.IDPOptions{Enabled: types.BoolValue(false)},
			},
			products: []*models.DomainProductFeatures{
				{
					Product:  utils.Addr("cspm"),
					Features: []string{"iom", "ioa", "sensormgmt", "dspm", "vulnerability_scanning"},
				},
				{
					Product:  utils.Addr("idp"),
					Features: []string{"default"},
				},
			},
			cloudAccount: &models.DomainCloudAWSAccountV1{
				ResourceMetadata: &models.DomainAWSAccountResourceMetadata{
					AwsCloudtrailRegion: "us-east-1",
				},
			},
			expectedModel: fcs.CloudAWSAccountModel{
				RealtimeVisibility: &fcs.RealtimeVisibilityOptions{
					Enabled:          types.BoolValue(true),
					CloudTrailRegion: types.StringValue("us-east-1"),
				},
				SensorManagement:      &fcs.SensorManagementOptions{Enabled: types.BoolValue(true)},
				DSPM:                  &fcs.DSPMOptions{Enabled: types.BoolValue(true)},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{Enabled: types.BoolValue(true)},
				IDP: &fcs.IDPOptions{
					Enabled: types.BoolValue(true),
					Status:  types.StringValue("configured"),
				},
			},
		},
		{
			name: "nil IDP remains nil",
			initialModel: fcs.CloudAWSAccountModel{
				IDP: nil,
			},
			products: []*models.DomainProductFeatures{
				{
					Product:  utils.Addr("cspm"),
					Features: []string{"iom"},
				},
			},
			cloudAccount: &models.DomainCloudAWSAccountV1{
				ResourceMetadata: &models.DomainAWSAccountResourceMetadata{},
			},
			expectedModel: fcs.CloudAWSAccountModel{
				IDP: nil,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()

			fcs.UpdateFeatureStatesFromProducts(ctx, &tt.initialModel, tt.products, tt.cloudAccount)

			if tt.expectedModel.RealtimeVisibility != nil {
				require.NotNil(t, tt.initialModel.RealtimeVisibility)
				assert.Equal(t, tt.expectedModel.RealtimeVisibility.Enabled, tt.initialModel.RealtimeVisibility.Enabled)
				if !tt.expectedModel.RealtimeVisibility.CloudTrailRegion.IsNull() {
					assert.Equal(t, tt.expectedModel.RealtimeVisibility.CloudTrailRegion, tt.initialModel.RealtimeVisibility.CloudTrailRegion)
				}
			}

			if tt.expectedModel.SensorManagement != nil {
				require.NotNil(t, tt.initialModel.SensorManagement)
				assert.Equal(t, tt.expectedModel.SensorManagement.Enabled, tt.initialModel.SensorManagement.Enabled)
			}

			if tt.expectedModel.DSPM != nil {
				require.NotNil(t, tt.initialModel.DSPM)
				assert.Equal(t, tt.expectedModel.DSPM.Enabled, tt.initialModel.DSPM.Enabled)
			}

			if tt.expectedModel.VulnerabilityScanning != nil {
				require.NotNil(t, tt.initialModel.VulnerabilityScanning)
				assert.Equal(t, tt.expectedModel.VulnerabilityScanning.Enabled, tt.initialModel.VulnerabilityScanning.Enabled)
			}

			if tt.expectedModel.IDP != nil {
				require.NotNil(t, tt.initialModel.IDP)
				assert.Equal(t, tt.expectedModel.IDP.Enabled, tt.initialModel.IDP.Enabled)
				assert.Equal(t, tt.expectedModel.IDP.Status, tt.initialModel.IDP.Status)
			} else {
				assert.Nil(t, tt.initialModel.IDP)
			}
		})
	}
}

func TestBuildPatchAccount_AgentlessRoles(t *testing.T) {
	ctx := context.Background()

	plan := fcs.CloudAWSAccountModel{
		AccountID: types.StringValue("123456789012"),
		DSPM: &fcs.DSPMOptions{
			Enabled:  types.BoolValue(true),
			RoleName: types.StringValue("stored-dspm-role"),
		},
		VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{
			Enabled:  types.BoolValue(true),
			RoleName: types.StringValue("stored-vuln-role"),
		},
	}

	tests := []struct {
		name         string
		config       fcs.CloudAWSAccountModel
		expectedDSPM string
		expectedVuln string
	}{
		{
			name: "role names set in the config are sent",
			config: fcs.CloudAWSAccountModel{
				DSPM:                  &fcs.DSPMOptions{RoleName: types.StringValue("stored-dspm-role")},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{RoleName: types.StringValue("stored-vuln-role")},
			},
			expectedDSPM: "stored-dspm-role",
			expectedVuln: "stored-vuln-role",
		},
		{
			name: "unset role names are not sent",
			config: fcs.CloudAWSAccountModel{
				DSPM:                  &fcs.DSPMOptions{RoleName: types.StringNull()},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{RoleName: types.StringNull()},
			},
		},
		{
			name:   "unset blocks send no role",
			config: fcs.CloudAWSAccountModel{},
		},
		{
			name: "only the set role is sent",
			config: fcs.CloudAWSAccountModel{
				DSPM:                  &fcs.DSPMOptions{RoleName: types.StringValue("stored-dspm-role")},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{RoleName: types.StringNull()},
			},
			expectedDSPM: "stored-dspm-role",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patch, diags := fcs.BuildPatchAccount(ctx, plan, tt.config)
			require.False(t, diags.HasError(), "unexpected diagnostics: %v", diags)
			require.NotNil(t, patch)

			assert.Equal(t, tt.expectedDSPM, patch.DspmRole)
			assert.Equal(t, tt.expectedVuln, patch.VulnerabilityScanningRole)
		})
	}
}

func TestWrapCloudAWSAccount_AgentlessRoles(t *testing.T) {
	ctx := context.Background()

	const (
		integrationRole = "CrowdStrike-CSAgentlessIntegrationRole-abcd1234"
		dspmScanner     = "CrowdStrike-CSAgentlessScannerRole-abcd1234"
		vulnScanner     = "CrowdStrike-CSAgentlessScannerRole-efgh5678"
		legacyRole      = "CrowdStrikeAgentlessScanningIntegrationRole"
	)
	roleArn := func(name string) string { return "arn:aws:iam::123456789012:role/" + name }

	tests := []struct {
		name                     string
		settings                 map[string]any
		features                 []string
		expectedRoleName         string
		expectedScannerRoleName  string
		expectedUseAffixes       bool
		expectedDSPMRoleName     string
		expectedVulnScanRoleName string
	}{
		{
			name: "new flow registration with DSPM",
			settings: map[string]any{
				"dspm.role":                      roleArn(integrationRole),
				"dspm.scanner.role":              roleArn(dspmScanner),
				"agentless.use_resource_affixes": "true",
			},
			features:                []string{"iom", "dspm"},
			expectedRoleName:        integrationRole,
			expectedScannerRoleName: dspmScanner,
			expectedUseAffixes:      true,
			expectedDSPMRoleName:    integrationRole,
		},
		{
			name: "vulnerability scanning only uses its own roles",
			settings: map[string]any{
				"dspm.role":                           roleArn(legacyRole),
				"dspm.scanner.role":                   roleArn(dspmScanner),
				"vulnerability_scanning.role":         roleArn(integrationRole),
				"vulnerability_scanning.scanner.role": roleArn(vulnScanner),
				"agentless.use_resource_affixes":      "true",
			},
			features:                 []string{"iom", "vulnerability_scanning"},
			expectedRoleName:         integrationRole,
			expectedScannerRoleName:  vulnScanner,
			expectedUseAffixes:       true,
			expectedDSPMRoleName:     legacyRole,
			expectedVulnScanRoleName: integrationRole,
		},
		{
			name: "both enabled uses the DSPM roles",
			settings: map[string]any{
				"dspm.role":                           roleArn(integrationRole),
				"dspm.scanner.role":                   roleArn(dspmScanner),
				"vulnerability_scanning.role":         roleArn(integrationRole),
				"vulnerability_scanning.scanner.role": roleArn(vulnScanner),
				"agentless.use_resource_affixes":      "true",
			},
			features:                 []string{"iom", "dspm", "vulnerability_scanning"},
			expectedRoleName:         integrationRole,
			expectedScannerRoleName:  dspmScanner,
			expectedUseAffixes:       true,
			expectedDSPMRoleName:     integrationRole,
			expectedVulnScanRoleName: integrationRole,
		},
		{
			name: "old flow registration",
			settings: map[string]any{
				"dspm.role":                   roleArn(legacyRole),
				"vulnerability_scanning.role": roleArn(legacyRole),
			},
			features:                 []string{"iom", "dspm"},
			expectedRoleName:         legacyRole,
			expectedDSPMRoleName:     legacyRole,
			expectedVulnScanRoleName: legacyRole,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			model := fcs.CloudAWSAccountModel{
				DSPM:                  &fcs.DSPMOptions{RoleName: types.StringUnknown()},
				VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{RoleName: types.StringUnknown()},
			}
			account := &models.DomainCloudAWSAccountV1{
				AccountID:        "123456789012",
				AccountType:      "commercial",
				ResourceMetadata: &models.DomainAWSAccountResourceMetadata{},
				Settings:         tt.settings,
				Products: []*models.DomainProductFeatures{
					{Product: utils.Addr("cspm"), Features: tt.features},
				},
			}

			diags := fcs.WrapCloudAWSAccount(&model, ctx, account)
			require.False(t, diags.HasError(), "unexpected diagnostics: %v", diags)

			assert.Equal(t, types.StringValue(tt.expectedRoleName), model.AgentlessScanningRoleName)
			assert.Equal(t, types.StringValue(tt.expectedScannerRoleName), model.AgentlessScanningScannerRoleName)
			assert.Equal(t, types.BoolValue(tt.expectedUseAffixes), model.AgentlessUseResourceAffixes)
			assert.Equal(t, types.StringValue(tt.expectedDSPMRoleName), model.DSPM.RoleName)
			assert.Equal(t, types.StringValue(tt.expectedVulnScanRoleName), model.VulnerabilityScanning.RoleName)
		})
	}
}

func TestNewAgentlessRoleChanges(t *testing.T) {
	modelWithAffixes := func(dspmEnabled, vulnEnabled bool, prefix, suffix string, useAffixes types.Bool) fcs.CloudAWSAccountModel {
		return fcs.CloudAWSAccountModel{
			ResourceNamePrefix:          types.StringValue(prefix),
			ResourceNameSuffix:          types.StringValue(suffix),
			AgentlessUseResourceAffixes: useAffixes,
			DSPM: &fcs.DSPMOptions{
				Enabled:  types.BoolValue(dspmEnabled),
				RoleName: types.StringValue("stored-role"),
			},
			VulnerabilityScanning: &fcs.VulnerabilityScanningOptions{
				Enabled:  types.BoolValue(vulnEnabled),
				RoleName: types.StringValue("stored-role"),
			},
		}
	}
	model := func(dspmEnabled, vulnEnabled bool, prefix string, useAffixes bool) fcs.CloudAWSAccountModel {
		return modelWithAffixes(dspmEnabled, vulnEnabled, prefix, "", types.BoolValue(useAffixes))
	}
	withoutFeatures := func(m fcs.CloudAWSAccountModel) fcs.CloudAWSAccountModel {
		m.DSPM = nil
		m.VulnerabilityScanning = nil
		return m
	}
	allChanged := fcs.AgentlessRoleChanges{DSPM: true, VulnerabilityScanning: true, AgentlessScanning: true}

	tests := []struct {
		name           string
		plan           fcs.CloudAWSAccountModel
		state          fcs.CloudAWSAccountModel
		dspmConfigRole types.String
		vulnConfigRole types.String
		expected       fcs.AgentlessRoleChanges
	}{
		{
			name:           "no change keeps unset roles",
			plan:           model(true, false, "", true),
			state:          model(true, false, "", true),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{},
		},
		{
			name:           "enabling DSPM can assign unset roles",
			plan:           model(true, false, "", false),
			state:          model(false, false, "", false),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{DSPM: true, VulnerabilityScanning: true, AgentlessScanning: true},
		},
		{
			name:           "enabling DSPM keeps an unchanged configured role",
			plan:           model(true, false, "", false),
			state:          model(false, false, "", false),
			dspmConfigRole: types.StringValue("stored-role"),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{VulnerabilityScanning: true, AgentlessScanning: true},
		},
		{
			name:           "a changed configured role changes",
			plan:           model(true, false, "", true),
			state:          model(true, false, "", true),
			dspmConfigRole: types.StringValue("new-role"),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{DSPM: true, AgentlessScanning: true},
		},
		{
			name:           "an unknown configured role changes",
			plan:           model(true, false, "", true),
			state:          model(true, false, "", true),
			dspmConfigRole: types.StringUnknown(),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{DSPM: true, AgentlessScanning: true},
		},
		{
			name:           "a prefix change rebuilds generated roles",
			plan:           model(true, false, "new-", true),
			state:          model(true, false, "old-", true),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{DSPM: true, VulnerabilityScanning: true, AgentlessScanning: true},
		},
		{
			name:           "a prefix change keeps old flow roles",
			plan:           model(true, false, "new-", false),
			state:          model(true, false, "old-", false),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{},
		},
		{
			name:           "a suffix change rebuilds generated roles",
			plan:           modelWithAffixes(true, false, "", "-new", types.BoolValue(true)),
			state:          modelWithAffixes(true, false, "", "-old", types.BoolValue(true)),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       allChanged,
		},
		{
			name:           "a prefix change can rebuild roles when the marker isn't in state yet",
			plan:           modelWithAffixes(true, false, "new-", "", types.BoolNull()),
			state:          modelWithAffixes(true, false, "old-", "", types.BoolNull()),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       allChanged,
		},
		{
			name:           "disabling DSPM can change unset roles",
			plan:           model(false, false, "", true),
			state:          model(true, false, "", true),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       allChanged,
		},
		{
			name:           "enabling Vulnerability scanning can assign unset roles",
			plan:           model(false, true, "", false),
			state:          model(false, false, "", false),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       allChanged,
		},
		{
			name:           "missing feature blocks on both sides keep unset roles",
			plan:           withoutFeatures(model(false, false, "", false)),
			state:          withoutFeatures(model(false, false, "", false)),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       fcs.AgentlessRoleChanges{},
		},
		{
			name:           "a feature block missing from the state counts as a change",
			plan:           model(true, false, "", false),
			state:          withoutFeatures(model(false, false, "", false)),
			dspmConfigRole: types.StringNull(),
			vulnConfigRole: types.StringNull(),
			expected:       allChanged,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changes := fcs.NewAgentlessRoleChanges(tt.plan, tt.state, tt.dspmConfigRole, tt.vulnConfigRole)
			assert.Equal(t, tt.expected, changes)
		})
	}
}

// generatedIntegrationRole matches the agentless integration role name CrowdStrike generates.
func generatedIntegrationRole(prefix string) *regexp.Regexp {
	return regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "CSAgentlessIntegrationRole-[a-z0-9]{8}$")
}

// generatedScannerRole matches the agentless scanner role name CrowdStrike generates.
func generatedScannerRole(prefix string) *regexp.Regexp {
	return regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "CSAgentlessScannerRole-[a-z0-9]{8}$")
}

// expectAgentlessRolesUnknown checks that the agentless scanning role values CrowdStrike assigns are planned as unknown.
func expectAgentlessRolesUnknown(resourceName string) []plancheck.PlanCheck {
	var checks []plancheck.PlanCheck
	for _, attr := range []tfjsonpath.Path{
		tfjsonpath.New("dspm").AtMapKey("role_name"),
		tfjsonpath.New("vulnerability_scanning").AtMapKey("role_name"),
		tfjsonpath.New("dspm_role_name"),
		tfjsonpath.New("dspm_role_arn"),
		tfjsonpath.New("agentless_scanning_role_name"),
		tfjsonpath.New("agentless_scanning_scanner_role_name"),
		tfjsonpath.New("agentless_use_resource_affixes"),
	} {
		checks = append(checks, plancheck.ExpectUnknownValue(resourceName, attr))
	}
	return checks
}

func testAccCloudAwsAccountConfig_agentlessDisabled(account, prefix string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id           = %[1]q
  resource_name_prefix = %[2]q
}
`, account, prefix)
}

func testAccCloudAwsAccountConfig_dspmNoRoleName(account, prefix string) string {
	return fmt.Sprintf(`
resource "crowdstrike_cloud_aws_account" "test" {
  account_id           = %[1]q
  resource_name_prefix = %[2]q
  dspm = {
    enabled = true
  }
}
`, account, prefix)
}

// TestAccCloudAwsAccountResourceDSPMNoRoleName checks that CrowdStrike assigns the role names
// when role_name isn't set, and that they're stable across plans.
func TestAccCloudAwsAccountResourceDSPMNoRoleName(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_dspmNoRoleName(accountID, "tfacc-"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestMatchResourceAttr(fullResourceName, "dspm.role_name", generatedIntegrationRole("tfacc-")),
					resource.TestCheckResourceAttrPair(fullResourceName, "dspm.role_name", fullResourceName, "dspm_role_name"),
					resource.TestCheckResourceAttrPair(fullResourceName, "dspm.role_name", fullResourceName, "agentless_scanning_role_name"),
					resource.TestMatchResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", generatedScannerRole("tfacc-")),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "true"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_dspmNoRoleName(accountID, "tfacc-"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
			{
				ResourceName:                         fullResourceName,
				ImportState:                          true,
				ImportStateId:                        accountID,
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "account_id",
				// Not read back on import; covered by the CloudTrail tests
				ImportStateVerifyIgnore: []string{"realtime_visibility.cloudtrail_region"},
			},
			// A prefix change can rebuild the generated role names
			{
				Config: testAccCloudAwsAccountConfig_dspmNoRoleName(accountID, "tfacc2-"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: expectAgentlessRolesUnknown(fullResourceName),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "resource_name_prefix", "tfacc2-"),
					resource.TestMatchResourceAttr(fullResourceName, "dspm.role_name", generatedIntegrationRole("tfacc2-")),
					resource.TestCheckResourceAttrPair(fullResourceName, "dspm.role_name", fullResourceName, "agentless_scanning_role_name"),
					resource.TestMatchResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", generatedScannerRole("tfacc2-")),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "true"),
				),
			},
		},
	})
}

// TestAccCloudAwsAccountResourceEnableDSPMNoRoleName checks that enabling DSPM on a registration
// created without agentless scanning gets the role names CrowdStrike generates.
func TestAccCloudAwsAccountResourceEnableDSPMNoRoleName(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
		PreCheck:                 func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				Config: testAccCloudAwsAccountConfig_agentlessDisabled(accountID, "tfacc-"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "false"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.enabled", "false"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_dspmNoRoleName(accountID, "tfacc-"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: expectAgentlessRolesUnknown(fullResourceName),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "dspm.enabled", "true"),
					resource.TestMatchResourceAttr(fullResourceName, "dspm.role_name", generatedIntegrationRole("tfacc-")),
					resource.TestCheckResourceAttrPair(fullResourceName, "dspm.role_name", fullResourceName, "agentless_scanning_role_name"),
					resource.TestMatchResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", generatedScannerRole("tfacc-")),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "true"),
				),
			},
			{
				Config: testAccCloudAwsAccountConfig_dspmNoRoleName(accountID, "tfacc-"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
			},
		},
	})
}

// TestAccCloudAwsAccountResourceRoleNameDefaultUpgrade checks that state written by the
// last release, which defaulted role_name to the legacy role, plans no changes with this provider.
func TestAccCloudAwsAccountResourceRoleNameDefaultUpgrade(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				ExternalProviders: map[string]resource.ExternalProvider{
					"crowdstrike": {
						Source:            "crowdstrike/crowdstrike",
						VersionConstraint: "1.2.0",
					},
				},
				Config: testAccCloudAwsAccountConfig_bothDSPMAndVulnEnabledNoRoles(accountID),
			},
			{
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				Config:                   testAccCloudAwsAccountConfig_bothDSPMAndVulnEnabledNoRoles(accountID),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "dspm.role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_scanning_role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
				),
			},
		},
	})
}

// TestAccCloudAwsAccountResourceRoleNameDefaultUpgradeNoBlocks checks that state written by the last
// release without the dspm/vulnerability_scanning blocks plans no changes with this provider, and that
// enabling them afterwards gets the role names CrowdStrike generates.
func TestAccCloudAwsAccountResourceRoleNameDefaultUpgradeNoBlocks(t *testing.T) {
	fullResourceName := fmt.Sprintf("%s.%s", crowdstrikeAWSAccountResourceType, "test")
	accountID := fmt.Sprintf("000000%s", sdkacctest.RandStringFromCharSet(6, acctest.CharSetNum))
	t.Logf("Using account_id=%s", accountID)

	resource.ParallelTest(t, resource.TestCase{
		PreCheck: func() { acctest.PreCheck(t) },
		Steps: []resource.TestStep{
			{
				ExternalProviders: map[string]resource.ExternalProvider{
					"crowdstrike": {
						Source:            "crowdstrike/crowdstrike",
						VersionConstraint: "1.2.0",
					},
				},
				Config: testAccCloudAwsAccountConfig_minimal(accountID),
			},
			{
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				Config:                   testAccCloudAwsAccountConfig_minimal(accountID),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectEmptyPlan(),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(fullResourceName, "dspm.role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
					resource.TestCheckResourceAttr(fullResourceName, "vulnerability_scanning.role_name", "CrowdStrikeAgentlessScanningIntegrationRole"),
				),
			},
			{
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				Config:                   testAccCloudAwsAccountConfig_bothDSPMAndVulnEnabledNoRoles(accountID),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: expectAgentlessRolesUnknown(fullResourceName),
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestMatchResourceAttr(fullResourceName, "dspm.role_name", generatedIntegrationRole("")),
					resource.TestCheckResourceAttrPair(fullResourceName, "dspm.role_name", fullResourceName, "vulnerability_scanning.role_name"),
					resource.TestMatchResourceAttr(fullResourceName, "agentless_scanning_scanner_role_name", generatedScannerRole("")),
					resource.TestCheckResourceAttr(fullResourceName, "agentless_use_resource_affixes", "true"),
				),
			},
		},
	})
}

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
