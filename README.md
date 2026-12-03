# DevOps agent skills

Public Agent Skills for coding agents (Cursor, Claude Code, and others that read `SKILL.md`).

Install:

```bash
npx skills add abdelrhman2148/devops-agent-skills
```

## Skills in this repo

| Skill | What it does |
|---|---|
| `arm-template-parameter-sanitizer` | Offline scan of ARM templates, parameter files and Bicep for hardcoded secrets, weak password parameters, unused parameters and a short list of insecure defaults. |

## Layout

```
skills/arm-template-parameter-sanitizer/
  SKILL.md          # name + description frontmatter (required by skills.sh)
  README.md
  scripts/          # stdlib Python scanner
  references/
  examples/         # dirty and clean fixtures
```

## License

MIT. Copyright (c) 2026 Abdelrhman Fikri.

The scanners are read-only and offline. Review findings before changing infrastructure. No warranty.
