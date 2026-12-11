# Changelog

## [2.7.0] - 2026-12-08

### Run-TenantUserConfigAudit.ps1

- Added a separate Entra sign-in and selected Microsoft 365 user-activity SOC review stream.
- Added explainable flags for sign-in risk/failure patterns, legacy mail protocols, inbox forwarding, sharing, identity/application changes, and high-volume file activity.
- Added selectable review windows, source coverage notes, CSV export, and email summary.
- Requires `AuditLog.Read.All` and an Entra ID P1 or P2 license for sign-in log retrieval.

### Documentation

- Documented user-activity review usage, flag rules, permissions, and sign-in retention limits.

## [2.6.2] - 2026-12-08

### Run-TenantConfigAudit.ps1

- Populate `Workload` from the Graph `service` field with audit-data and record-type fallbacks.
- Add `AuditRecordType` to preserve the detailed Graph audit event type in CSV exports.

### Documentation

- Documented workload source precedence and the additional audit record type field.

## [2.6.1] - 2026-12-08

### Run-TenantConfigAudit.ps1

- Use the readable rule name in `New-TransportRule` and `Set-TransportRule` notes, omit the redundant identity GUID, and preserve other setting changes.

## [2.6.0] - 2026-12-08

### Run-TenantConfigAudit.ps1

- Parse Conditional Access `PolicyDetail` values and identify added or removed users in policy include/exclude lists.
- Resolve Conditional Access policy IDs to display names and cache the responses with other directory lookups.
- Added `Policy.Read.All` as an app permission for Conditional Access policy-name lookups.

### Documentation

- Documented the Conditional Access permission and policy/user note summaries.

## [2.5.1] - 2026-12-08

### Run-TenantConfigAudit.ps1

- Use the readable target name in `Remove-TransportRule` notes and omit the redundant identity GUID while retaining other setting details.

## [2.5.0] - 2026-12-08

### Run-TenantConfigAudit.ps1

- Cache successful directory identity responses locally for 30 days and skip Graph lookups for cached IDs.

### Documentation

- Documented identity cache lifetime and manual refresh.

## [2.4.0] - 2026-12-07

### Run-TenantConfigAudit.ps1

- Added email dashboard tables counting records by admin user, operation, and client IP.
- Improved audit notes by resolving identity GUIDs to directory display names when available.
- Added `Directory.Read.All` as a required app permission for directory-object lookups.

### Documentation

- Documented the identity lookup permission, dashboard, and lookup fallback behavior.

## [2.3.0] - 2026-12-07

### Run-TenantConfigAudit.ps1

- Added a `Notes` CSV column with readable policy create, update, and delete summaries while preserving raw `ModifiedSettings`.

### Documentation

- Documented the new CSV notes and raw-detail columns.

## [2.2.4] - 2026-12-07

### Documentation

- Highlighted the required batch-logon right for non-SYSTEM task identities and documented the associated Task Scheduler error.

## [2.2.3] - 2026-12-07

### Documentation

- Clarified that deployment, report, log, and certificate paths use the `Audit.OutputDirectory` value in the local configuration file.

## [2.2.2] - 2026-12-07

### Setup-AppServerEnvironment.ps1

- Locate machine private-key files in either the CNG or legacy CryptoAPI machine-key directory, including legacy-provider keys exposed through `RSACng`.

## [2.2.1] - 2026-12-07

### Setup-AppServerEnvironment.ps1

- Shortened the local task account description passed to `New-LocalUser` to stay within its 48-character limit.

## [2.2.0] - 2026-12-07

### Setup-AppServerEnvironment.ps1

- Changed the scheduled-task identity default from SYSTEM to a dedicated local standard account (`M365TenantAuditSvc`).
- Creates the configured local account when needed and prompts for its password without storing credentials in the shared configuration file.
- Rejects disabled local accounts and directly rejects task identities in the local Administrators group.
- Applies certificate private-key and audit-directory permissions to either selected non-SYSTEM identity.
- Retained gMSA support and added an explicit `AllowLocalSystem` opt-in, disabled by default, with a blast-radius warning when enabled.
- Registers local-user tasks with entered credentials and gMSA tasks with a limited run level; SYSTEM remains a high-privilege last-resort option.
- Corrected certificate-rotation console guidance to update the shared `TenantConfigAudit.config.psd1` thumbprint.

### Documentation and Configuration

- Updated the example config to default to the dedicated local account and require explicit opt-in for SYSTEM.
- Added the LocalSystem/gMSA/local-account comparison, password-rotation guidance, and accurate LocalMachine certificate-store details to the README and runbook.
- Updated release and component versions to 2.2.0 where behavior or documentation changed.

## [2.1.0] - 2026-12-07

### Configuration

- Added `TenantConfigAudit.config.example.psd1` as the shared template for tenant, mail, Exchange, audit, and app-server settings.
- Added `TenantConfigAudit.config.psd1` to `.gitignore` so populated tenant configuration is not committed.
- Updated all active scripts to load the local PSD1 data file from the script directory and fail clearly when required values are missing or invalid.
- Removed duplicated per-script configuration literals for tenant IDs, client ID, certificate thumbprint, sender/recipient, mailbox/group, output path, and app-server task settings.
- Updated deployment instructions to create the local config, copy it beside each script, and update the certificate thumbprint centrally.

### Validation

- PowerShell parser checks pass for all active scripts.
- The example configuration imports with `Import-PowerShellDataFile`.

## [2.0.4] - 2026-12-07

### Setup-AppServerEnvironment.ps1

- Added optional gMSA scheduled-task identity support while keeping SYSTEM as the default.
- Validates gMSA format and local availability with `Test-ADServiceAccount` before configuring the task.
- Grants the gMSA read access to the certificate private key and Modify access to the audit directory; runs the task with a limited run level.
- Requires explicit replacement before changing an existing task identity.
- Prevents setup from running on a domain controller.

### Documentation

- Added gMSA prerequisites, deployment steps, identity security guidance, and domain-controller warning to the runbook and README.

## [2.0.3] - 2026-12-07

### Setup-AppServerEnvironment.ps1

- Added a script version value and bumped the script version to 2.0.1.
- Reuses AllUsers Graph modules on reruns and installs only missing modules, avoiding unrequested module upgrades.
- Temporarily trusts PSGallery only when module installation is needed, then restores its prior trust setting.
- Stops if multiple valid certificates match the configured subject instead of selecting a potentially unregistered certificate arbitrarily.
- Explicitly overwrites the exported public `.cer` file with the selected certificate.
- Clearly warns when a new certificate is generated so the Entra app registration and audit-script thumbprint can be updated before the task runs.
- Leaves an existing scheduled task unchanged by default; `$ReplaceExistingTask` must be enabled to replace its configuration.

### Documentation

- Documented app-server setup rerun behavior and certificate/task update requirements in the runbook and README.

## [2.0.2] - 2026-12-07

### Setup-ExchangeAuditMailbox.ps1

- Made reruns report and accept an existing sender mailbox only after verifying it is a shared mailbox with the configured alias and primary SMTP address.
- Added exact proxy-address membership validation against the resolved mailbox.
- Added failure paths for sender addresses assigned to another recipient, a different mailbox alias, or a target alias without the expected sender address.
- Existing valid mailboxes continue through the remaining mailbox, group, and application access-policy checks.

### Documentation

- Documented existing-mailbox behavior and sender-address collision handling in the runbook and README.

## [2.0.1] - 2026-12-07

### Setup-ExchangeAuditMailbox.ps1

- Added an explicit connected-session check after interactive Exchange Online authentication.
- Kept the standard interactive sign-in; device-code authentication is not enabled.

### Documentation

- Documented that a federated-login browser error at a temporary localhost callback is only ignorable when the script confirms the Exchange Online connection and proceeds.
- Clarified that the audit app registration does not need a redirect/callback URL for this delegated Exchange administrator sign-in.

## [2.0.0] - 2026-12-07

### Run-TenantConfigAudit.ps1

- Added a script version value and `.VERSION` header.
- Removed the runtime dependency on `New-MgSecurityAuditLogQuery` and `Get-MgSecurityAuditLogQuery`.
- Added direct Graph REST submission and status polling through `Invoke-MgGraphRequest`.
- Kept Microsoft Graph SDK authentication and mail-send support.
- Removed the unnecessary `Microsoft.Graph.Security` module import.
- Added zero-result CSV generation with report headers.
- Changed report filenames to include the run timestamp to prevent same-day report overwrites.
- Added a 3 MB CSV attachment limit; oversized reports are sent as a summary and remain available in the configured audit output directory.
- Expanded filtering for app-style and system/service-principal identities.
- Restricted cleanup to CSV and log files.
- Added a guarded Graph disconnect in `finally`.

### Setup-AppServerEnvironment.ps1

- Added a script version value and `.VERSION` header.
- Removed the `Microsoft.Graph.Security` module because this script no longer requires its SDK cmdlets.
- Added reusable certificate discovery for valid, non-expiring certificates with the configured subject and private key.
- Prevented rerunning setup from creating duplicate certificates while the existing certificate remains valid.
- Added `StartWhenAvailable` to the scheduled-task settings.

### Setup-ExchangeAuditMailbox.ps1

- Added a script version value and `.VERSION` header.
- Added sender-policy verification after policy creation or reuse.
- Added a clear warning when an existing application access policy does not currently grant the sender mailbox.
- Preserved the final `Test-ApplicationAccessPolicy` verification step.

### Documentation

- Updated the runbook to remove the unnecessary Security module requirement.
- Documented direct REST query use and certificate reuse.
- Added `README.md` with deployment, validation, runtime behavior, and troubleshooting guidance.
- Added `VERSION.md` with semantic-version rules and component version mapping.

### Validation

- Parsed all three active PowerShell scripts and found no syntax errors.
- Confirmed `Send-MgUserMail`, `Invoke-MgGraphRequest`, and core Microsoft Graph authentication cmdlets are available in the installed module set.
- Confirmed `New-MgSecurityAuditLogQuery` and `Get-MgSecurityAuditLogQuery` are not exported by the locally available `Microsoft.Graph.Security` module.
