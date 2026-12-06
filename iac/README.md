# Infrastructure as code

Terraform for what already runs the site: the Azure resource group, the Static Web App
and its custom domains, and the Cloudflare DNS records that point at it.
The live resources were imported into state on 2026-12-06; nothing was recreated.

```
iac/
  bootstrap/bootstrap.sh   one-time: state storage + GitHub OIDC identities (no secrets)
  bootstrap/find-ids.sh    prints the names and IDs Terraform needs
  terraform/               the configuration
```

## One-time setup

1. **Find the IDs.** Create a Cloudflare API token limited to this zone with
   *Zone.DNS Read* and *Zone.Zone Read*, then:
   ```sh
   az login
   CLOUDFLARE_API_TOKEN=... iac/bootstrap/find-ids.sh
   ```
2. **Bootstrap state and identities.**
   ```sh
   SITE_RG=<resource group from step 1> iac/bootstrap/bootstrap.sh
   ```
3. **First import, locally.**
   ```sh
   cd iac/terraform
   cp terraform.tfvars.example terraform.tfvars   # fill in from step 1
   cp backend.hcl.example backend.hcl             # from step 2
   export CLOUDFLARE_API_TOKEN=...                 # token with Zone.DNS Edit
   terraform init -backend-config=backend.hcl
   terraform plan
   ```
   The plan must say **only "to import"** and no change or destroy. If it shows a change,
   adjust the variable (for example `dns_proxied`) until the code matches what is live.
   Then `terraform apply`. (Done on 2026-12-06: 6 imported, 0 destroyed. `imports.tf` was removed afterwards.)
4. **GitHub.** Add the repository variables printed by `bootstrap.sh`, plus
   `TF_RESOURCE_GROUP_NAME`, `TF_RESOURCE_GROUP_LOCATION`, `TF_LOCATION`, `TF_STATIC_WEB_APP_NAME`, `TF_CLOUDFLARE_ZONE_ID`,
   `TF_APEX_RECORD_ID`, `TF_WWW_RECORD_ID` and `TF_DNS_PROXIED`.
   Add two secrets: `CLOUDFLARE_API_TOKEN_READ` (DNS Read) and, in a `production`
   environment with you as required reviewer, `CLOUDFLARE_API_TOKEN_EDIT` (DNS Edit).

## Day to day

- A pull request that touches `iac/terraform/` runs fmt, validate and plan
  with the read-only identity; the plan summary is on the run page.
- To apply: Actions > Terraform > Run workflow on `main` with *apply* ticked,
  then approve the `production` environment.

## Site deploy without a stored token

The site workflow signs in to Azure with OIDC as `gh-opsbydefault-site-deploy` and reads
the Static Web Apps deployment token at run time. That identity can only read the
Static Web App and list its secrets. After this works, reset the old token so the copy
in GitHub is useless, and delete the secret:

```sh
az staticwebapp secrets reset-api-key -n swa-opsbydefault -g rg-opsbydefault
gh secret delete AZURE_STATIC_WEB_APPS_API_TOKEN_ORANGE_MEADOW_066A3BB0F -R opsbydefault/opsbydefault-site
```

## Security choices

- No long-lived Azure credentials: GitHub Actions signs in with OIDC.
- Plan and apply use separate identities; only apply can write, and only after approval.
- State is in a storage account with shared keys disabled, versioning and 30-day soft delete.
- Cloudflare tokens are scoped to one zone, read-only for plan.
- Dependabot keeps actions and providers current. Pinning actions to commit SHAs is the next step.
