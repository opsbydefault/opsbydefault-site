resource "azurerm_resource_group" "site" {
  name     = var.resource_group_name
  location = var.resource_group_location
  tags     = var.resource_group_tags
}

resource "azurerm_static_web_app" "site" {
  name                = var.static_web_app_name
  resource_group_name = azurerm_resource_group.site.name
  location            = var.location
  sku_tier            = "Free"
  sku_size            = "Free"
  tags                = var.tags

  # The GitHub link and deployment token are managed by the portal/workflow, not here.
  lifecycle {
    ignore_changes = [repository_url, repository_branch, repository_token]
  }
}

resource "azurerm_static_web_app_custom_domain" "apex" {
  static_web_app_id = azurerm_static_web_app.site.id
  domain_name       = var.domain
  validation_type   = "dns-txt-token"

  # Azure does not return the validation type after import.
  lifecycle {
    ignore_changes = [validation_type]
  }
}

resource "azurerm_static_web_app_custom_domain" "www" {
  for_each = var.www_record_id == "" ? {} : { www = var.www_record_id }

  static_web_app_id = azurerm_static_web_app.site.id
  domain_name       = "www.${var.domain}"
  validation_type   = "cname-delegation"

  lifecycle {
    ignore_changes = [validation_type]
  }

  depends_on = [cloudflare_dns_record.www]
}
