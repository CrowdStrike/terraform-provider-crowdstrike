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

# Look up the Okta OAuth2 connector so the catalog id is not hardcoded.
data "crowdstrike_ngsiem_data_connector" "okta" {
  name = "Okta Data Connector (OAuth2)"
}

resource "crowdstrike_ngsiem_data_connector_config" "okta" {
  connector_id = data.crowdstrike_ngsiem_data_connector.okta.id
  name         = "example-okta-system-log"

  # Pass connector fields flat. This resource wraps them in a top-level
  # "path" object before calling the API, which is the shape Falcon stores.
  # For Okta OAuth2 the only field is the org hostname, with no scheme.
  params = jsonencode({
    domain = var.okta_domain
  })

  # Credentials are a separate JSON blob. Falcon substitutes the literal
  # strings "{client_id}" (issuer and subject) and "{jwt_assertion}" when it
  # builds the client assertion; leave those placeholders unchanged.
  # private_key is an object: file_name plus base64-encoded PEM contents, not
  # a raw PEM string.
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
