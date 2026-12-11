# M365 Tenant Configuration Audit

This repository audits Microsoft 365 tenant configuration changes from a rolling 180-day Unified Audit Log window and provides a separate user-activity SOC review stream. Both reports are exported to CSV and emailed using an app-only Microsoft Graph certificate.

## Components

| File | Current version | Purpose |
| --- | --- | --- |
| `Run-TenantConfigAudit.ps1` | 2.6.2 | Runs the Graph audit query, filters accounts, creates the report, emails it, and rotates old files. |
| `Run-TenantUserConfigAudit.ps1` | 1.0.0 | Collects Entra sign-ins and selected M365 user events, applies explainable review flags, exports CSV, and emails the summary. |
| `Setup-AppServerEnvironment.ps1` | 2.2.3 | Installs missing Graph modules, manages the LocalMachine certificate, and configures a local-user, gMSA, or explicitly enabled SYSTEM task. |
| `Setup-ExchangeAuditMailbox.ps1` | 2.1.0 | Creates the shared sender mailbox and Exchange application access policy. |
| `TenantConfigAudit.config.example.psd1` | 2.2.0 | Template for the populated, local configuration file used by all scripts. |
| `M365-TenantConfig-Audit-Runbook.md` | 2.7.0 | End-to-end deployment and operations instructions. |

## Prerequisites

- Windows Server with PowerShell 7.
- Microsoft Entra app registration with application consent for `AuditLogsQuery.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`, `Policy.Read.All`, and `Mail.Send`.
- An Entra ID P1 or P2 license is required to retrieve sign-in logs through Microsoft Graph; sign-in availability is also subject to tenant retention.
- Exchange Administrator access for mailbox and application access-policy setup.
- Administrator access to the application server.
- The default dedicated local task account is created by setup; its password must be stored and managed using an approved organizational process.
- The scheduled-task identity must be able to read the LocalMachine certificate private key and modify the audit output directory; setup grants these permissions to non-SYSTEM identities.
- Ensure the selected non-SYSTEM identity is allowed to log on as a batch job under local/domain policy.
- If using gMSA: an AD-provisioned account authorized for the app server and the ActiveDirectory PowerShell module.

## Scheduled Task Identity

The default is a dedicated, non-administrative local account named `M365TenantAuditSvc`. Setup creates it if needed and prompts for its password; the password is never written to the PSD1 file. Task Scheduler stores the supplied password for unattended execution. Manage the password through an approved vault or Windows LAPS process. If it is changed, update the task's stored credentials by setting `AppServer.ReplaceExistingTask = $true` and rerunning setup, or update the task through your approved operations process.

For an existing 2.1.0 deployment, merge `TaskAccountType = "LocalUser"`, `TaskLocalAccountName = "M365TenantAuditSvc"`, and `AllowLocalSystem = $false` into the existing `AppServer` config. Existing tasks are intentionally left unchanged; set `AppServer.ReplaceExistingTask = $true` for the one-time identity migration, then return it to `$false`.

| Attribute | `LocalSystem` | gMSA | Dedicated local account (default) |
| --- | --- | --- | --- |
| Local host privileges | Full OS control with powerful privileges such as `SeTcbPrivilege` and `SeDebugPrivilege`; high blast radius if the task or its files are compromised. | Intended as a standard user; setup checks direct membership in local Administrators, and AD admins must ensure no nested group grants administrative access. | Standard local user; setup adds it to Users and checks direct membership in local Administrators. |
| Graph certificate | This deployment uses `Cert:\LocalMachine\My`, not a per-user `CurrentUser` store. SYSTEM has broad access to the machine key. | Same LocalMachine certificate; setup grants the gMSA read access to the private key. | Same LocalMachine certificate; setup grants the local account read access to the private key. |
| Password management | No separate password. | Managed by Active Directory (30-day default rotation interval; configurable by AD). | Manual or organizationally managed (for example, Windows LAPS or a vault); update the task credentials after a password change. |
| AD/domain dependency | None for task logon; network access uses the server's computer account. | Requires AD, a KDS root key, host authorization, and local gMSA installation. | None; task logon works without AD connectivity. |

Graph app-only authentication uses the certificate, so gMSA Kerberos benefits are not required for this workload. Use a gMSA when organizational policy or domain-managed password rotation justifies the dependency. Keep `AppServer.AllowLocalSystem = $false` unless a security review approves SYSTEM as a last resort on this dedicated app server. Never run this task on a domain controller.

## Quick Deployment

1. Copy `TenantConfigAudit.config.example.psd1` to `TenantConfigAudit.config.psd1` and populate it, including `Audit.OutputDirectory` with the path you want to use. The populated file is Git-ignored and must be kept alongside the scripts.
2. Follow [M365-TenantConfig-Audit-Runbook.md](M365-TenantConfig-Audit-Runbook.md) from Phase 1 through Phase 4.
3. Run:

```powershell
pwsh.exe -ExecutionPolicy Bypass -File .\Setup-ExchangeAuditMailbox.ps1
pwsh.exe -ExecutionPolicy Bypass -File .\Setup-AppServerEnvironment.ps1
```

4. Copy `Run-TenantConfigAudit.ps1`, `Run-TenantUserConfigAudit.ps1`, and `TenantConfigAudit.config.psd1` to the directory configured by `Audit.OutputDirectory`, then perform a manual run.

## Runtime Behavior

- Queries the prior 180 days using UTC timestamps.
- Polls the asynchronous audit job every 20 seconds for up to 30 minutes.
- Paginates Graph record responses.
- Exports a timestamped CSV under the directory configured by `Audit.OutputDirectory`.
- Populates `Workload` from the Graph service field, with audit-data and record-type fallbacks; includes the detailed Graph `AuditRecordType` separately.
- Adds readable audit-change summaries and identity lookups in `Notes` while retaining raw property changes in `ModifiedSettings`.
- Summarizes new, updated, and removed Exchange transport rules by readable rule name and omits the redundant identity GUID.
- Summarizes Conditional Access policy updates by policy display name and lists added or removed users by name.
- Resolves identity GUIDs in audit notes to directory display names where available.
- Caches successful directory lookups locally for 30 days and queries Graph only for uncached identity IDs.
- Includes email dashboard tables counting records by admin user, operation, and client IP.
- Creates a header-only CSV when no human-admin changes are found.
- Emails the report as a CSV attachment when the CSV is 3 MB or smaller.
- Retains and deletes CSV/log files according to `LogRetentionDays`.

## User-Activity SOC Review

Run the separate stream for a rolling review window:

```powershell
pwsh.exe -ExecutionPolicy Bypass -File .\Run-TenantUserConfigAudit.ps1 -ReviewDays 30
```

Use `-ReviewDays 90` for a quarterly Unified Audit Log review. Sign-ins are queried for at most the most recent 30 days, and the actual sign-in window depends on tenant retention. Longer sign-in reviews require sign-in logs exported to a separate retained data source.

The CSV includes sign-ins and selected inbox-rule, sharing, file-download/deletion, account, application-consent, and role-change activities. Explainable flags include:

- Microsoft Entra risk levels and at-risk state.
- Failed sign-ins, with a higher flag for at least five failures from one user and IP within 15 minutes.
- Legacy mail client sign-ins.
- Inbox-rule changes, with a higher flag when forwarding or redirect targets are present.
- Anonymous sharing links, sharing changes, and security-relevant identity/application operations.
- At least 100 file downloads or 50 file deletions by one user within 15 minutes.

Flags state which rule matched and are review indicators, not determinations of malicious activity. Thresholds should be reviewed against normal tenant usage. Unified Audit Log results may be incomplete if the Graph query reports its record-count limit was exceeded.

The user-activity script requires `AuditLog.Read.All` in addition to `AuditLogsQuery.Read.All` and `Mail.Send`. It uses the same local config and output directory but generates separate `UserActivity_SOC_Review_*.csv` and `UserActivity_Run_*.log` files.

`Setup-AppServerEnvironment.ps1` schedules the tenant-configuration audit only. To automate monthly or quarterly user-activity reviews, create a separate Task Scheduler task that runs the command above under the approved audit service identity.

## Validation

- Confirm `AuditRun_*.log` in the configured output directory ends with a successful email message.
- Confirm the CSV exists and contains only the expected human administrator identities.
- Confirm `Graph_HumanAdmin_TenantConfig_Audit_*.csv` is present in the configured output directory.
- Confirm the recipient received the email or the log contains the oversized-file warning.
- Confirm the scheduled task reports exit code `0`.

## Troubleshooting

- Module command missing: rerun `Setup-AppServerEnvironment.ps1` and open a new `pwsh.exe`.
- Certificate authentication failure: compare the LocalMachine certificate thumbprint with the app registration and `Tenant.CertificateThumbprint` in `TenantConfigAudit.config.psd1`.
- Configuration file missing: copy `TenantConfigAudit.config.example.psd1` to `TenantConfigAudit.config.psd1`, populate required fields, and place the actual file next to the script being run.
- App-server setup reruns: existing AllUsers Graph modules are reused; a new certificate requires updating Entra ID and `Tenant.CertificateThumbprint`; existing scheduled tasks remain unchanged unless `AppServer.ReplaceExistingTask` is enabled.
- Multiple matching certificates: setup stops and lists the matching thumbprints; verify which certificate is configured in Entra ID and `TenantConfigAudit.config.psd1` before removing ambiguity.
- Do not run the app-server setup or task on a domain controller. The default local account has no AD dependency; gMSA is an optional domain-managed identity. SYSTEM is disabled unless `AppServer.AllowLocalSystem` is explicitly set to `$true`, and should be used only after reviewing its host-wide blast radius.
- Audit query permission failure: verify tenant admin consent and live tenant access for `AuditLogsQuery.Read.All`.
- Identity names remain GUIDs: verify tenant admin consent for `Directory.Read.All` and check `AuditRun_*.log` for lookup warnings.
- Conditional Access policy names remain IDs: verify tenant admin consent for `Policy.Read.All` and check `AuditRun_*.log` for lookup warnings.
- User-activity sign-in query fails: verify `AuditLog.Read.All` admin consent and that the tenant has an Entra ID P1 or P2 license.
- If cached identity names are outdated, remove `AuditIdentityCache.json` from the configured output directory to refresh them on the next run.
- Email failure: verify `Mail.Send` consent and run `Test-ApplicationAccessPolicy`.
- Federated sign-in shows `ERR_CONNECTION_REFUSED` on a temporary localhost URL: do not add a callback URL or switch to device-code sign-in automatically. Continue only if the setup script confirms the Exchange Online connection and proceeds.
- Exchange setup reports an existing sender address: it proceeds only when the address is the primary SMTP address of the expected shared mailbox; a collision with another recipient or a secondary proxy causes the script to stop.
- No records: confirm Unified Audit Log retention and availability; verify operation filters cover the workload.

## Version Information

See [VERSION.md](VERSION.md) and [CHANGELOG.md](CHANGELOG.md). Future reviews and changes should append a new changelog entry and update script headers and component versions.
