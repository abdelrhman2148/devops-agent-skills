---
name: arm-template-parameter-sanitizer
description: Scans ARM templates, ARM parameter files, Bicep and bicepparam files for hardcoded secrets, password-like parameters that are not secure, unused parameters, and a fixed set of insecure resource defaults (public storage, weak TLS, open NSG rules). Use when reviewing an Azure template before deploy or a pull request.
version: 1.0.0
license: MIT
author: Abdelrhman Fikri
tags: [azure, arm, bicep, parameters, secrets, devops, security]
---

# ARM Template Parameter Sanitizer

Offline, read-only check for Azure infrastructure templates. Point it at a folder of ARM JSON, parameter files, Bicep or bicepparam; it reports hardcoded secrets, weak parameter types, unused parameters and a short list of insecure defaults.

## When to use

- You are reviewing an ARM or Bicep template before a deployment or a pull request.
- A parameters file might contain a password, connection string or storage key.
- You want a quick go/no-go on public storage, weak TLS, open management-port NSG rules or secret outputs.

## Workflow

1. Ask the user for the files or folders that hold templates and parameter files.
2. Run the scanner (read-only, offline):
   `python3 scripts/sanitize_arm_params.py <paths>`
   Add `--format json` when you want to post-process the result.
3. Read the output. `BLOCKER` must be fixed before deploy. `WARN` should be reviewed (unused parameters, public network access, secret-named outputs).
4. For each blocker, propose a fix: change password parameters to `secureString` (or `@secure()` in Bicep), remove default values and parameter-file literals for secrets, use a Key Vault reference, tighten TLS and firewall properties, and stop emitting secrets as outputs.
5. Re-run until exit code 0. Exit codes: 0 no blockers, 1 blockers found, 2 bad arguments or no supported files.

## Rules

- Never edit templates without showing the diff first; report findings, then propose fixes.
- Report the scanner's output verbatim; do not invent findings it did not print.
- The script is file-based. It does not call Azure, so it cannot see what is already deployed, Key Vault policies, or parameter values passed only at deploy time on the command line.
- Example inputs in `examples/` are synthetic. The values labelled as secrets are fake and exist only to exercise the checks.
- Do not print a discovered secret value back to the user in full; describe the finding using the scanner's message, which already avoids echoing the secret.

## Files

- `scripts/sanitize_arm_params.py` - the scanner (stdlib only, self-contained).
- `references/what-it-flags.md` - the checks and how to fix them.
- `examples/` - synthetic templates, parameter files and expected output.
