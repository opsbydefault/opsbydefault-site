variable "subscription_id" {
  description = "Azure subscription that holds the site."
  type        = string
}

variable "resource_group_name" {
  description = "Existing resource group of the Static Web App."
  type        = string
}

variable "location" {
  description = "Azure region of the existing resource group and Static Web App, e.g. westeurope."
  type        = string
}

variable "static_web_app_name" {
  description = "Name of the existing Static Web App resource (not its hostname)."
  type        = string
}

variable "domain" {
  description = "Apex domain of the site."
  type        = string
  default     = "opsbydefault.com"
}

variable "cloudflare_zone_id" {
  description = "Cloudflare zone ID of the domain (Overview page, right column)."
  type        = string
}

variable "apex_record_id" {
  description = "Cloudflare record ID of the apex CNAME, for import. Find it with iac/bootstrap/find-ids.sh."
  type        = string
}

variable "www_record_id" {
  description = "Cloudflare record ID of the www CNAME, for import. Empty if there is no www record yet."
  type        = string
  default     = ""
}

variable "dns_proxied" {
  description = "Whether Cloudflare proxies the site records. Must match what is live today; plan shows any difference."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags applied to Azure resources."
  type        = map(string)
  default = {
    project    = "opsbydefault"
    managed_by = "terraform"
  }
}
