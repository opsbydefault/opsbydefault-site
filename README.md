# opsbydefault.com

Privacy, Security & AI Governance, operationalized by default.

Personal site and working lab of Andi Isufati.

## Stack

- **Hosting:** Azure Static Web Apps (Free plan)
- **DNS & domain:** Cloudflare
- **CI/CD:** GitHub Actions
- **IaC:** Terraform, with GitHub OIDC to Azure (see `iac/README.md`)
- **Content:** plain HTML + CSS. No JavaScript, no cookies, no trackers, no third-party requests.

## Structure

```
/                   Hub page
/privacy/           Data Protection & Privacy  (future: privacy.opsbydefault.com)
/security/          Information Security       (future: sec.opsbydefault.com)
/ai/                AI Governance              (future: ai.opsbydefault.com)
/dev/               Development                (future: dev.opsbydefault.com)
/infra/             IT Infrastructure          (future: infra.opsbydefault.com)
/assets/            Stylesheet and favicon
staticwebapp.config.json   Security headers and 404 handling
iac/                Terraform for Azure and Cloudflare (see iac/README.md)
```

## Security headers

Set globally in `staticwebapp.config.json`: a strict Content-Security-Policy (self only, no inline code),
HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`
and `Cross-Origin-Opener-Policy`.
