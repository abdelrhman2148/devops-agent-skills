# What the scanner flags

The script only reports the checks below. If a risk is not in this list, say so and do not invent it.

## Secrets and parameter types

- A parameter whose name looks like a secret (password, key, token, connection string, credential and similar) and is not `secureString` or `secureObject` in ARM, or is missing `@secure()` in Bicep, is a BLOCKER.
- A non-empty `defaultValue` or parameter-file / bicepparam assignment on a secret-named parameter is a BLOCKER. Do not store secrets in the template. Prefer a Key Vault reference in the parameters file (`reference.keyVault` in ARM, `az.getSecret` in bicepparam).
- Values that look like a storage connection string (AccountKey or SharedAccessKey), a password in a connection string, a private key PEM, or a JWT-like token are BLOCKER wherever they appear as a parameter default, a variable, or a resource property.
- ARM parameter files that store a secret-named `value` (instead of a Key Vault `reference`) are BLOCKER.
- An output whose name looks like a secret is a WARN: deployment outputs are visible in deployment history.

## Unused parameters

- ARM: a parameter never referenced via `parameters('name')` is a WARN.
- Bicep: a parameter whose identifier never appears after its declaration is a WARN. This is a simple word-boundary count, not a full Bicep compiler.

## Insecure resource defaults

Storage accounts (`Microsoft.Storage/storageAccounts`):

- `supportsHttpsTrafficOnly` false is a BLOCKER.
- `allowBlobPublicAccess` true, `minimumTlsVersion` TLS1_0 or TLS1_1, `publicNetworkAccess` Enabled, `networkAcls.defaultAction` Allow, and `allowSharedKeyAccess` true are WARN.

Key Vault (`.../vaults`): `enableSoftDelete` false, public network access Enabled, and TLS below 1.2 are WARN.

SQL servers: public network access Enabled, or `minimalTlsVersion` 1.0 or 1.1, is WARN.

Any resource: `encryption.enabled` false or `sslEnforcement` Disabled is a BLOCKER.

Network security groups: an inbound Allow rule from `*`, `0.0.0.0/0` or `Internet` to port 22, 3389 or `*` is a BLOCKER.

CORS `allowedOrigins` of `*` is a WARN.

The same storage, TLS, public-network, soft-delete, sslEnforcement and CORS literals are also detected in Bicep by line match.

## What it will not catch

- Values passed only at deploy time (`az deployment ... --parameters`) and never written to a file.
- Secrets hidden in unusual property names that do not match the name list or the value patterns.
- Full Bicep compile errors, module graphs across unreadable sibling packages, or live Azure policy compliance.
