provider "azurerm" {
  features {}

  subscription_id = var.subscription_id
  # Locally: az login. In GitHub Actions: OIDC (ARM_USE_OIDC=true), no stored secret.
  storage_use_azuread = true
}

provider "cloudflare" {
  # Reads CLOUDFLARE_API_TOKEN from the environment.
  # Scope the token to this one zone: Zone.DNS Edit + Zone.Zone Read.
}
