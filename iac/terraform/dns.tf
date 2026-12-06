# Apex: CNAME flattened by Cloudflare to the Static Web App hostname.
resource "cloudflare_dns_record" "apex" {
  zone_id = var.cloudflare_zone_id
  name    = var.domain
  type    = "CNAME"
  content = azurerm_static_web_app.site.default_host_name
  ttl     = 1
  proxied = var.dns_proxied
  comment = "Azure Static Web App (managed by Terraform)"
}

resource "cloudflare_dns_record" "www" {
  for_each = var.www_record_id == "" ? {} : { www = var.www_record_id }

  zone_id = var.cloudflare_zone_id
  name    = "www.${var.domain}"
  type    = "CNAME"
  content = azurerm_static_web_app.site.default_host_name
  ttl     = 1
  proxied = var.dns_proxied
  comment = "Azure Static Web App (managed by Terraform)"
}
