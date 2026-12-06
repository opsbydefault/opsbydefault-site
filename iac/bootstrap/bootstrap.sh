#!/usr/bin/env bash
# One-time setup, run locally after `az login` with Owner (or Contributor + User Access Administrator)
# on the subscription. Creates:
#   1. A storage account for Terraform state (no shared keys, versioning, soft delete).
#   2. Two Entra app registrations for GitHub Actions OIDC (no client secrets):
#        - plan:  read-only on the site resource group, runs on pull requests and on main
#        - apply: Contributor on the site resource group, runs only in the "production" environment
# Safe to re-run: existing resources are reused.
set -euo pipefail

REPO="${REPO:-opsbydefault/opsbydefault-site}"
SITE_RG="${SITE_RG:?Set SITE_RG to the resource group of the Static Web App}"
LOCATION="${LOCATION:-westeurope}"
STATE_RG="${STATE_RG:-rg-opsbydefault-tfstate}"
STATE_SA="${STATE_SA:-stopsbydefaulttfstate}" # globally unique, 3-24 lowercase letters/digits

# GitHub can put immutable IDs in the OIDC subject (repo:owner@<id>/repo@<id>:...),
# so federated credentials are created for both the name and the ID form.
# Pass OWNER_ID and REPO_ID to skip the lookup. Otherwise use gh (authenticated),
# falling back to the public API, which rate-limits shared IPs such as Cloud Shell.
if [ -z "${OWNER_ID:-}" ] || [ -z "${REPO_ID:-}" ]; then
  if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
    GH_JSON="$(gh api "repos/${REPO}")"
  else
    GH_JSON="$(curl -fsS "https://api.github.com/repos/${REPO}")"
  fi
  OWNER_ID="$(echo "$GH_JSON" | jq -r .owner.id)"
  REPO_ID="$(echo "$GH_JSON" | jq -r .id)"
fi
REPO_IDS="${REPO%%/*}@${OWNER_ID}/${REPO##*/}@${REPO_ID}"

SUB_ID="$(az account show --query id -o tsv)"
TENANT_ID="$(az account show --query tenantId -o tsv)"
SITE_RG_ID="/subscriptions/${SUB_ID}/resourceGroups/${SITE_RG}"

# A new subscription may not have the Storage provider registered yet;
# Azure then answers SubscriptionNotFound instead of a clear error.
echo "==> Registering resource provider Microsoft.Storage"
az provider register --namespace Microsoft.Storage --wait -o none

echo "==> State storage: ${STATE_RG}/${STATE_SA}"
az group create -n "$STATE_RG" -l "$LOCATION" --tags project=opsbydefault purpose=tfstate -o none
az storage account create -n "$STATE_SA" -g "$STATE_RG" -l "$LOCATION" \
  --sku Standard_LRS --kind StorageV2 --https-only true --min-tls-version TLS1_2 \
  --allow-blob-public-access false --allow-shared-key-access false -o none
az storage account blob-service-properties update -n "$STATE_SA" -g "$STATE_RG" \
  --enable-versioning true --enable-delete-retention true --delete-retention-days 30 -o none
# Management-plane create: works without a data-plane role or shared keys.
az storage container-rm create --storage-account "$STATE_SA" -g "$STATE_RG" -n tfstate -o none
SA_ID="$(az storage account show -n "$STATE_SA" -g "$STATE_RG" --query id -o tsv)"

# You also need data access to state for local runs.
ME="$(az ad signed-in-user show --query id -o tsv)"
az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
  --role "Storage Blob Data Contributor" --scope "$SA_ID" -o none 2>/dev/null || true

make_app() { # $1 = display name; prints appId
  local id
  id="$(az ad app list --display-name "$1" --query '[0].appId' -o tsv)"
  if [ -z "$id" ]; then
    id="$(az ad app create --display-name "$1" --query appId -o tsv)"
  fi
  az ad sp show --id "$id" -o none 2>/dev/null || az ad sp create --id "$id" -o none
  echo "$id"
}

fed() { # $1 = appId, $2 = credential name, $3 = subject
  az ad app federated-credential list --id "$1" --query "[?name=='$2'] | [0].name" -o tsv | grep -q . && return 0
  az ad app federated-credential create --id "$1" -o none --parameters "{
    \"name\": \"$2\",
    \"issuer\": \"https://token.actions.githubusercontent.com\",
    \"subject\": \"$3\",
    \"audiences\": [\"api://AzureADTokenExchange\"]
  }"
}

assign() { # $1 = appId, $2 = role, $3 = scope
  local oid
  oid="$(az ad sp show --id "$1" --query id -o tsv)"
  az role assignment create --assignee-object-id "$oid" --assignee-principal-type ServicePrincipal \
    --role "$2" --scope "$3" -o none 2>/dev/null || true
}

echo "==> Plan identity"
PLAN_APP="$(make_app gh-opsbydefault-terraform-plan)"
fed "$PLAN_APP" github-pr "repo:${REPO}:pull_request"
fed "$PLAN_APP" github-main "repo:${REPO}:ref:refs/heads/main"
fed "$PLAN_APP" github-pr-ids "repo:${REPO_IDS}:pull_request"
fed "$PLAN_APP" github-main-ids "repo:${REPO_IDS}:ref:refs/heads/main"
assign "$PLAN_APP" "Reader" "$SITE_RG_ID"
assign "$PLAN_APP" "Storage Blob Data Contributor" "$SA_ID" # state lock needs a blob lease

# Reader cannot call the list* actions the provider uses to read the Static Web App.
ROLE_NAME="Static Web App Secrets Reader (opsbydefault)"
ROLE_JSON="{
  \"Name\": \"${ROLE_NAME}\",
  \"Description\": \"Lets terraform plan read Static Web App properties.\",
  \"Actions\": [
    \"Microsoft.Web/staticSites/read\",
    \"Microsoft.Web/staticSites/listSecrets/action\",
    \"Microsoft.Web/staticSites/listAppSettings/action\"
  ],
  \"AssignableScopes\": [\"${SITE_RG_ID}\"]
}"
if az role definition list --name "$ROLE_NAME" --query '[0].id' -o tsv | grep -q .; then
  az role definition update -o none --role-definition "$ROLE_JSON"
else
  az role definition create -o none --role-definition "$ROLE_JSON"
  sleep 20
fi
assign "$PLAN_APP" "$ROLE_NAME" "$SITE_RG_ID"

echo "==> Site deploy identity"
# The Static Web Apps deploy action needs the deployment token. Instead of storing it
# in GitHub, the workflow signs in with OIDC and reads it at run time.
DEPLOY_APP="$(make_app gh-opsbydefault-site-deploy)"
fed "$DEPLOY_APP" github-pr "repo:${REPO}:pull_request"
fed "$DEPLOY_APP" github-main "repo:${REPO}:ref:refs/heads/main"
fed "$DEPLOY_APP" github-pr-ids "repo:${REPO_IDS}:pull_request"
fed "$DEPLOY_APP" github-main-ids "repo:${REPO_IDS}:ref:refs/heads/main"
assign "$DEPLOY_APP" "$ROLE_NAME" "$SITE_RG_ID"

echo "==> Apply identity"
APPLY_APP="$(make_app gh-opsbydefault-terraform-apply)"
fed "$APPLY_APP" github-env-production "repo:${REPO}:environment:production"
fed "$APPLY_APP" github-env-production-ids "repo:${REPO_IDS}:environment:production"
assign "$APPLY_APP" "Contributor" "$SITE_RG_ID"
assign "$APPLY_APP" "Storage Blob Data Contributor" "$SA_ID"

cat <<OUT

Done. Add these as GitHub repository variables (Settings > Secrets and variables > Actions > Variables):

  AZURE_TENANT_ID        = ${TENANT_ID}
  AZURE_SUBSCRIPTION_ID  = ${SUB_ID}
  AZURE_CLIENT_ID_PLAN   = ${PLAN_APP}
  AZURE_CLIENT_ID_APPLY  = ${APPLY_APP}
  AZURE_CLIENT_ID_DEPLOY = ${DEPLOY_APP}
  TF_STATE_RG            = ${STATE_RG}
  TF_STATE_SA            = ${STATE_SA}

and the site values printed by find-ids.sh. Then create the "production" environment
with yourself as required reviewer, and the two Cloudflare tokens described in iac/README.md.
OUT
