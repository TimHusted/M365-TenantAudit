# Version Information

## Current Release

- **Release:** 2.7.0
- **Compatibility:** PowerShell 7+ on Windows
- **Scope:** Active scripts and documentation in the repository root, excluding `EarlierVersions/`

## Component Versions

| Component | Version |
| --- | --- |
| `Run-TenantConfigAudit.ps1` | 2.6.2 |
| `Run-TenantUserConfigAudit.ps1` | 1.0.0 |
| `Setup-AppServerEnvironment.ps1` | 2.2.3 |
| `Setup-ExchangeAuditMailbox.ps1` | 2.1.0 |
| `TenantConfigAudit.config.example.psd1` | 2.2.0 |
| `M365-TenantConfig-Audit-Runbook.md` | 2.7.0 |
| `README.md` | 2.7.0 |
| `VERSION.md` | 2.7.0 |
| `CHANGELOG.md` | 2.7.0 |

## Versioning Policy

Use semantic versioning:

- `MAJOR`: incompatible Graph API, configuration, authentication, or deployment behavior.
- `MINOR`: backward-compatible functionality or operational improvements.
- `PATCH`: bug fixes and documentation corrections.

Update `ScriptVersion` or the script `.VERSION` block, `VERSION.md`, `README.md`, and `CHANGELOG.md` together whenever an active script or documented behavior changes.
