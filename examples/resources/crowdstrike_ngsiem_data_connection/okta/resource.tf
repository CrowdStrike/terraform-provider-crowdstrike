terraform {
  required_providers {
    crowdstrike = {
      source = "registry.terraform.io/crowdstrike/crowdstrike"
    }
  }
}

provider "crowdstrike" {}

variable "okta_domain" {
  description = "Okta org hostname only, with no scheme. Example: example.okta.com."
  type        = string
  default     = "example.okta.com"
}

variable "okta_client_id" {
  description = "Client ID of the Okta API Services application."
  type        = string
}

variable "okta_private_key_pem" {
  description = "PEM-encoded private key for the Okta API Services application. base64encode wraps this into auth; do not commit a real key."
  type        = string
  sensitive   = true
}

# Look up the connector to get its id. Do not hardcode the catalog id.
data "crowdstrike_ngsiem_data_connector" "okta" {
  name = "Okta Data Connector (OAuth2)"
}

# Reusable connector config (see crowdstrike_ngsiem_data_connector_config).
# Pass domain flat in params; the resource adds the path wrapper. Client id
# and the private key are auth. issuer, subject, and client_assertion stay
# as the literal placeholders "{client_id}" and "{jwt_assertion}".
# private_key.contents is the base64-encoded PEM, not the raw PEM text.
resource "crowdstrike_ngsiem_data_connector_config" "okta" {
  connector_id = data.crowdstrike_ngsiem_data_connector.okta.id
  name         = "example-okta-system-log"

  # Pass connector fields flat. The config resource wraps them in "path"
  # before calling the API. domain is the org hostname, with no scheme.
  params = jsonencode({
    domain = var.okta_domain
  })

  auth = jsonencode({
    client_id         = var.okta_client_id
    jwt_bearer_config = {
      algorithm   = "RS256"
      issuer      = "{client_id}"
      subject     = "{client_id}"
      private_key = {
        file_name = "private.pem"
        contents  = base64encode(var.okta_private_key_pem)
      }
    }
    request           = {
      "x-www-form-urlencoded" = {
        client_assertion      = "{jwt_assertion}"
        client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        grant_type            = "client_credentials"
        scope                 = "okta.logs.read"
      }
    }
  })
}

# PULL connection referencing the config by id.
resource "crowdstrike_ngsiem_data_connection" "okta_system_log" {
  name         = "example-okta-system-log"
  connector_id = data.crowdstrike_ngsiem_data_connector.okta.id
  config_id    = crowdstrike_ngsiem_data_connector_config.okta.id

  # parser is REQUIRED. okta-sso is the parser for this connector.
  parser = "okta-sso"

  # Both enrichment flags are REQUIRED with no default. The console defaults
  # these to true, but this resource forces an explicit choice.
  enable_host_enrichment = true
  enable_user_enrichment = true

  description = "Example Okta system log pull via OAuth2"
}
