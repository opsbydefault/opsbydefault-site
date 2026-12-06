terraform {
  required_version = ">= 1.10.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.20"
    }
  }

  # State lives in an Azure Storage container created by iac/bootstrap/bootstrap.sh.
  # Values are passed at init time: terraform init -backend-config=backend.hcl
  backend "azurerm" {
    use_oidc         = true
    use_azuread_auth = true
  }
}
