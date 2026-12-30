terraform {
  required_providers {
    crowdstrike = {
      source = "crowdstrike/crowdstrike"
    }
  }
}

provider "crowdstrike" {}

data "crowdstrike_data_protection_sensitivity_label" "example" {
  id = "0123456789abcdef0123456789abcdef"
}

output "sensitivity_label_name" {
  value = data.crowdstrike_data_protection_sensitivity_label.example.name
}
