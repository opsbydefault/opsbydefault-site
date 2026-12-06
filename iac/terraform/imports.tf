# Bring the resources that already exist under Terraform without recreating them.
# After the first successful apply these blocks are no-ops and can be deleted.

locals {
  rg_id  = "/subscriptions/${var.subscription_id}/resourceGroups/${var.resource_group_name}"
  swa_id = "${local.rg_id}/providers/Microsoft.Web/staticSites/${var.static_web_app_name}"
}

import {
  to = azurerm_resource_group.site
  id = local.rg_id
}

import {
  to = azurerm_static_web_app.site
  id = local.swa_id
}

import {
  to = azurerm_static_web_app_custom_domain.apex
  id = "${local.swa_id}/customDomains/${var.domain}"
}

import {
  to = cloudflare_dns_record.apex
  id = "${var.cloudflare_zone_id}/${var.apex_record_id}"
}

import {
  for_each = var.www_record_id == "" ? {} : { www = var.www_record_id }
  to       = cloudflare_dns_record.www[each.key]
  id       = "${var.cloudflare_zone_id}/${each.value}"
}

import {
  for_each = var.www_record_id == "" ? {} : { www = var.www_record_id }
  to       = azurerm_static_web_app_custom_domain.www[each.key]
  id       = "${local.swa_id}/customDomains/www.${var.domain}"
}
