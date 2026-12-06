variable "subscription_id" {
  description = "Azure subscription that holds the site."
  type        = string
}

variable "resource_group_name" {
  description = "Existing resource group of the Static Web App."
  type        = string
}

variable "resource_group_location" {
  description = "Azure region of the existing resource group, e.g. swedencentral."
  type        = string
}

variable "location" {
  description = "Azure region of the existing Static Web App, e.g. eastus2."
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
  description = "Tags on the Static Web App. Defaults match what is live, so the import changes nothing."
  type        = map(string)
  default = {
    env     = "prod"
    project = "opsbydefault"
  }
}

variable "resource_group_tags" {
  description = "Tags on the resource group. Empty, as it is today."
  type        = map(string)
  default     = {}
}

variable "dmarc_policy" {
  description = "DMARC policy: none (monitor only), quarantine or reject."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "quarantine", "reject"], var.dmarc_policy)
    error_message = "dmarc_policy must be none, quarantine or reject."
  }
}

variable "dmarc_report_address" {
  description = "Where receivers send DMARC aggregate reports. Cloudflare DMARC Management's address for this zone, so reports show in the dashboard instead of a mailbox. Never a personal mailbox."
  type        = string
  default     = "1ab0668b605a4d2ebb9627f53f40e722@dmarc-reports.cloudflare.net"
}
