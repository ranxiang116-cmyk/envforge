# EnvForge

**100% Offline `.env` Converter, Secret Leak Auditor & Environment Diff Tool** (Web + Zero-Dependency Node.js CLI).

🔗 **Live Web App (Runs 100% Locally in Browser):** https://ranxiang116-cmyk.github.io/envforge/

## Features

- **Multi-format input detection**: `.env` (with `export`, comments, quotes), JSON objects, and `docker-compose.yml` `environment:` blocks
- **7 production-ready outputs**:
  - Kubernetes `Secret` YAML (UTF-8 Base64 encoded)
  - Kubernetes `ConfigMap` YAML (sensitive keys auto-excluded)
  - Sanitized `.env.example` template
  - `docker-compose.yml` with required secret guards (`${KEY:?missing}`)
  - GitHub Actions `env:` mapping + `gh secret set` / `gh variable set` bulk upload script
  - Terraform `variables.tf` (with `sensitive = true`) + `terraform.tfvars`
  - TypeScript `env.d.ts` + Zod `envSchema` runtime validator
- **Real-time secret & misconfiguration audit**: Detects AWS keys, GitHub PATs, Stripe live keys, AI API keys, Slack tokens, PEM private keys, database URIs with embedded passwords, weak secrets, and `NODE_TLS_REJECT_UNAUTHORIZED=0`
- **Masked `.env` Diff**: Compare staging vs production `.env` configs side by side without exposing secret values
- **Zero telemetry / zero uploads**: Safe for production secrets

## CLI Usage

```bash
# Convert .env to Kubernetes Secret YAML
node cli.mjs .env --format k8s-secret --name billing-secrets --namespace prod

# CI secret leak gate (exits code 2 on CRITICAL findings)
node cli.mjs .env.example --audit-strict

# Diff two env files with secrets masked
node cli.mjs --diff .env.staging .env.production
```

## Run Tests

```bash
node test.mjs
```

## Related Tools

- [SpecForge](https://ranxiang116-cmyk.github.io/specforge/) — Offline JSON / cURL to TypeScript, Zod, Pydantic, Go Struct, PostgreSQL DDL & Mock Data Generator

## License

MIT
