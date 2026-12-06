output "static_web_app_hostname" {
  description = "Default hostname of the Static Web App."
  value       = azurerm_static_web_app.site.default_host_name
}

output "static_web_app_id" {
  description = "Resource ID of the Static Web App."
  value       = azurerm_static_web_app.site.id
}
