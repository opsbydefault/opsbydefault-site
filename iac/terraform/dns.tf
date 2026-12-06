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

# DMARC: tells receiving mail servers what to do with mail that claims to come
# from this domain but fails SPF/DKIM checks. The domain only receives mail
# (Cloudflare Email Routing), so start with p=none to collect reports, then
# tighten to quarantine/reject once the reports look clean.
resource "cloudflare_dns_record" "dmarc" {
  zone_id = var.cloudflare_zone_id
  name    = "_dmarc.${var.domain}"
  type    = "TXT"
  content = "\"v=DMARC1; p=${var.dmarc_policy}; rua=mailto:${var.dmarc_report_address}; adkim=s; aspf=s\""
  ttl     = 1
  comment = "DMARC policy (managed by Terraform)"
}

# Google Search Console domain verification. Public by design; removing it
# un-verifies the domain in Search Console.
resource "cloudflare_dns_record" "google_site_verification" {
  zone_id = var.cloudflare_zone_id
  name    = var.domain
  type    = "TXT"
  content = "\"google-site-verification=WVzegxeQvdDK1cHkAkB8H8Do7xdFj6I-HMZDptl9qnc\""
  ttl     = 1
  comment = "Google Search Console verification (managed by Terraform)"
}
