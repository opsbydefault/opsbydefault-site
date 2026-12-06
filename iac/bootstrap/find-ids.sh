#!/usr/bin/env bash
# Prints the values terraform.tfvars and the GitHub variables need, from what is live today.
# Needs: az (logged in), curl, jq, and CLOUDFLARE_API_TOKEN with Zone.DNS Read on the zone.
set -euo pipefail
DOMAIN="${DOMAIN:-opsbydefault.com}"
CF="https://api.cloudflare.com/client/v4"
: "${CLOUDFLARE_API_TOKEN:?Set CLOUDFLARE_API_TOKEN}"

echo "== Azure Static Web Apps in $(az account show --query name -o tsv)"
az staticwebapp list --query "[].{name:name, resource_group:resourceGroup, location:location, sku:sku.name, hostname:defaultHostname}" -o table

echo
echo "== Custom domains"
az staticwebapp list --query "[].[name, resourceGroup]" -o tsv | while read -r name rg; do
  az staticwebapp hostname list -n "$name" -g "$rg" --query "[].{app:'${name}', domain:name, status:status}" -o table
done

cf() { curl -fsS -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" "$CF$1"; }

echo
ZONE_ID="$(cf "/zones?name=${DOMAIN}" | jq -r '.result[0].id')"
echo "== Cloudflare zone ${DOMAIN}: ${ZONE_ID}"
for n in "$DOMAIN" "www.$DOMAIN"; do
  cf "/zones/${ZONE_ID}/dns_records?name=${n}" |
    jq -r '.result[] | "\(.name)\t\(.type)\t\(.content)\tproxied=\(.proxied)\tid=\(.id)"'
done
