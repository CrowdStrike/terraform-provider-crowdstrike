terraform {
  required_providers {
    crowdstrike = {
      source = "registry.terraform.io/crowdstrike/crowdstrike"
    }
  }
}

provider "crowdstrike" {}

resource "crowdstrike_ngsiem_data_connector_config" "s3_access_logs" {
  # AWS S3 Access Log Data Connector from the connector catalog.
  connector_id = "07d3b89a204f41d988e198bd2d6536d8"
  name         = "prod-s3-access-logs"

  # Per-connector parameters, encoded as JSON. The exact shape is validated
  # server-side per connector. This S3 example uses IAM role authentication.
  params = jsonencode({
    account_id            = "123456789012"
    bucket                = "my-access-log-bucket"
    prefix                = "logs/"
    region                = "us-east-1"
    sqs_name              = "my-s3-notification-queue"
    authentication_method = "iam_assume_role"
    # Use the IAM role name. The external ID must match the sts:ExternalId
    # condition in the role trust policy.
    iam_assume_role = "crowdstrike-s3-ingest"
    external_id     = "replace-with-connector-external-id"
  })
}
