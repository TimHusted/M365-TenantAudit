# Microsoft 365 Tenant Configuration Audit — Deployment Runbook

**Target Runtime:** PowerShell 7 (`pwsh.exe`) on Windows Server  
**Authentication:** Non-Interactive App-Only (Certificate)  
**Audit Scope:** 180-Day Rolling Window (Exchange, Entra ID, SharePoint, Teams, Purview DLP, Power Platform DLP)

---

## Architecture & File Inventory

| Component / File | Execution Location | Purpose |
| :--- | :--- | :--- |
| **Entra ID App Registration** | Microsoft Entra Admin Center | Provides non-interactive Graph API access (`AuditLogsQuery.Read.All`, `AuditLog.Read.All`, `Directory.Read.All`, `Policy.Read.All` & `Mail.Send`). |
| `Setup-ExchangeAuditMailbox.ps1` | Admin Workstation (`pwsh`) | Provisions the dedicated shared mailbox and locks down `Mail.Send` via `ApplicationAccessPolicy`. |
| `Setup-AppServerEnvironment.ps1` | App Server (`pwsh` as Admin) | Installs Graph modules (`AllUsers`), generates `Cert:\LocalMachine\My` cert, and registers the Scheduled Task. |
| `Run-TenantConfigAudit.ps1` | App Server (`Audit.OutputDirectory` from config) | Executes the asynchronous 180-day Graph query, filters system accounts, exports CSV, and emails report. |
| `Run-TenantUserConfigAudit.ps1` | App Server (`Audit.OutputDirectory` from config) | Collects sign-ins and selected user activity, adds explainable flags, exports CSV, and emails summary. |
| `TenantConfigAudit.config.example.psd1` | Repository root | Safe-to-commit template for shared tenant, mail, Exchange, audit, and app-server settings. |
| `TenantConfigAudit.config.psd1` | Next to each script when run | Populated local configuration; ignored by Git and must be copied alongside scripts to each execution location. |
| `README.md` | Repository root | Installation, operations, troubleshooting, and verification guidance. |
| `VERSION.md` | Repository root | Current release version and component version mapping. |
| `CHANGELOG.md` | Repository root | Agent-readable record of changes between releases. |

---

## Shared Configuration (Complete Before Deployment)

All active scripts load `TenantConfigAudit.config.psd1` from the same directory as the script. Create the local configuration from the checked-in template:

```powershell
Copy-Item .\TenantConfigAudit.config.example.psd1 .\TenantConfigAudit.config.psd1
```

Edit the local file and set the tenant and application IDs, sender and recipient addresses, Exchange mailbox/group details, audit output settings, and app-server task identity. The certificate thumbprint can be filled in after Phase 3 generates the certificate. Do not commit the populated file; it is excluded by `.gitignore`. The config contains no passwords or private keys.

Set `Audit.OutputDirectory` in your populated config to the folder you want to use. Copy this same populated config alongside the scripts on the admin workstation and app server. Deploy both `Run-TenantConfigAudit.ps1` and `Run-TenantUserConfigAudit.ps1`, with their config copy, to the configured output directory on the app server. This avoids separate per-script settings, but each machine still needs the current copy.

## Phase 1: Entra ID App Registration (One-Time)

1. Sign in to the **Microsoft Entra Admin Center** as a Global Administrator or Application Administrator.
2. Navigate to **Identity > Applications > App registrations > New registration**.
   - **Name:** `M365-TenantConfig-Audit`
   - **Supported account types:** Accounts in this organizational directory only (Single tenant)
   - Click **Register**.
3. On the **Overview** blade, record both values in `TenantConfigAudit.config.psd1`:
   - **Application (client) ID** (`Tenant.ClientId`)
   - **Directory (tenant) ID** (`Tenant.TenantId`)
4. Navigate to **Manage > API permissions > Add a permission > Microsoft Graph > Application permissions**.
5. Search for and add the following five permissions:
   - `AuditLogsQuery.Read.All` *(Allows asynchronous Unified Audit Log queries)*
   - `AuditLog.Read.All` *(Allows reading Entra sign-in logs for the user-activity report)*
   - `Directory.Read.All` *(Allows resolving identity GUIDs in audit notes to directory names)*
   - `Policy.Read.All` *(Allows resolving Conditional Access policy names from policy IDs)*
   - `Mail.Send` *(Allows emailing the exported CSV report)*
6. Click **Grant admin consent for [Your Organization]** and confirm all five permissions show a green **Granted** status.

> **Important:** Do not close the App Registration blade yet—you will upload the `.cer` public certificate here in Phase 4.
>
> The audit script uses the authenticated Graph REST API directly through `Invoke-MgGraphRequest`; it does not require `New-MgSecurityAuditLogQuery` or `Get-MgSecurityAuditLogQuery`.
>
> `Directory.Read.All` is used to look up directory objects referenced by identity-like audit values. If an identity cannot be resolved, its GUID remains in the notes and a warning is logged.
>
> `Policy.Read.All` is used to look up Conditional Access policy display names and is also required to retrieve policy names in report notes.
>
> Microsoft Graph sign-in logs require an Entra ID P1 or P2 license. Their available history depends on tenant retention; the user-activity script requests no more than the most recent 30 days of sign-ins.

---

## Phase 2: Exchange Online Shared Mailbox & Access Lockdown

Run `Setup-ExchangeAuditMailbox.ps1` from an administrative workstation in PowerShell 7 (`pwsh.exe`) to create a free shared mailbox for sending reports and restrict the Entra ID app so it **cannot** send email from any other mailbox in your tenant.

1. Confirm `Mail.SenderAddress`, `Tenant.ClientId`, and the `Exchange` settings in `TenantConfigAudit.config.psd1` are correct.
2. Execute the script in PowerShell 7 and authenticate when prompted with an **Exchange Administrator** account:
   ```powershell
   pwsh.exe -File .\Setup-ExchangeAuditMailbox.ps1
   ```
   The script uses the normal interactive Exchange Online sign-in; it does not use device-code authentication, and no redirect/callback URL needs to be added to the audit app registration. With some federated sign-ins, the browser may show `ERR_CONNECTION_REFUSED` at a temporary `http://localhost:<port>` address after authentication. This browser page cannot be suppressed by the script. Ignore it only if PowerShell reports **“Exchange Online connection established.”** and continues the mailbox setup. If that confirmation does not appear, or the script stops at sign-in, treat it as a failed connection and retry or contact your identity/Exchange administrator.

   On reruns, the script reports an existing mailbox and continues only after confirming the sender address is the primary SMTP address of the configured shared mailbox. It stops if the address belongs to another recipient/mailbox, or if the target mailbox alias exists without that sender address. A secondary proxy address is not accepted as the configured sender address.
3. Verify the final console line outputs:
   - `AccessCheckResult : Granted` for `m365-audit@yourdomain.com`
   - `AccessCheckResult : Denied` for any other mailbox

---

## Phase 3: Application Server Environment & Certificate Setup

Run `Setup-AppServerEnvironment.ps1` on the Windows server that will execute the scheduled task.

> **Critical Requirement:** You must launch **PowerShell 7 (`pwsh.exe`) as Administrator**. Modules must be installed under `-Scope AllUsers` (`C:\Program Files\PowerShell\Modules`) so the scheduled task can load them. Do not run this setup on a domain controller; the script stops if it detects one.

The default task identity is a dedicated local standard user named `M365TenantAuditSvc`. When setup is applying the selected identity, it creates the account if it does not exist and prompts for a password. The account is added to the standard Users group; setup also stops if an existing account with that name is disabled or is a direct member of local Administrators. Store the password in an approved vault or manage it with Windows LAPS. The password is not saved in the shared configuration file. When setup registers the task, it passes the password to Task Scheduler, which stores the task credentials for unattended execution. Ensure the selected non-SYSTEM identity is permitted to log on as a batch job by local/domain policy.

The workload authenticates to Microsoft Graph using the app registration's certificate; it does not require SMB, SQL, or Active Directory access. The certificate is stored in `Cert:\LocalMachine\My` for all three task identities. Setup grants a selected non-SYSTEM identity read access to the private key and Modify access to the folder configured by `Audit.OutputDirectory`. This is not a per-user `CurrentUser` certificate store; protect the machine certificate and audit directory accordingly.

| Attribute | `LocalSystem` | gMSA | Dedicated local account (default) |
| --- | --- | --- | --- |
| Local host privileges | Full OS control with powerful privileges such as `SeTcbPrivilege` and `SeDebugPrivilege`; highest blast radius if the task or its files are compromised. | Intended as a standard user; setup checks direct membership in local Administrators, and AD admins must ensure no nested group grants administrative access. | Standard user; setup adds it to Users and checks direct membership in local Administrators. |
| Graph certificate | `LocalMachine\My`; SYSTEM has broad access to the machine key. | `LocalMachine\My`; setup grants the gMSA read access to the private key. | `LocalMachine\My`; setup grants the local account read access to the private key. |
| Password management | No separate password. | Managed by AD (30-day default rotation interval; configurable by AD). | Manual or organizationally managed (for example, Windows LAPS or a vault); update task credentials after a password change. |
| AD/domain dependency | None for task logon; network access uses the server's computer account. | Requires AD, a KDS root key, host authorization, and local gMSA installation. | None; task logon works without AD connectivity. |

Use the local account by default. Choose a gMSA when domain-managed password rotation or organizational policy justifies its AD dependency. SYSTEM is the last resort: it is disabled unless explicitly enabled in the config, and should only be considered on a dedicated, hardened app server. Never run this task on a domain controller. Limit who can modify the task, scripts, configuration, certificate, and audit directory.

To use a gMSA instead, have an AD administrator create it and restrict managed-password retrieval to this application server (or a group containing only approved hosts); do not grant it Domain Admin or local administrator rights. On the app server, install the ActiveDirectory PowerShell module and install/test the gMSA:

```powershell
Install-ADServiceAccount -Identity M365TenantConfigAudit
Test-ADServiceAccount -Identity M365TenantConfigAudit
```

The test must return `True` before enabling gMSA mode. Ensure the gMSA is permitted to log on as a batch job by your server policy.

1. Log on to the Application Server and open **PowerShell 7 (`pwsh.exe`) as Administrator**.
2. The example config defaults to a dedicated local account:
   ```powershell
   TaskAccountType      = "LocalUser"
   TaskLocalAccountName = "M365TenantAuditSvc"
   ```
   Setup prompts for a password when creating the account. If the account already exists, setup prompts for its current password when registering or replacing the scheduled task. The supplied username must match the configured local account.

   For an existing 2.1.0 deployment, merge `TaskAccountType = "LocalUser"`, `TaskLocalAccountName = "M365TenantAuditSvc"`, and `AllowLocalSystem = $false` into the existing `AppServer` hashtable. Existing tasks are left unchanged by default. To migrate an existing task to this identity, set `ReplaceExistingTask = $true` for that run, then set it back to `$false`.

   To use a gMSA, set these values in `TenantConfigAudit.config.psd1`:
   ```powershell
   AppServer = @{
       TaskAccountType    = "gMSA"
       TaskServiceAccount = "CONTOSO\M365TenantConfigAudit$"
   }
   ```
   Merge these entries into the existing `AppServer` hashtable; do not replace the rest of the configuration file. The script validates that the host can use the gMSA, grants it read access to the certificate private key and Modify access to the folder configured by `Audit.OutputDirectory`, and registers the task with a limited run level. It does not create the gMSA in AD.

   To use LocalSystem only after security review, set both:
   ```powershell
   TaskAccountType  = "SYSTEM"
   AllowLocalSystem = $true
   ```
   This explicit opt-in triggers a warning. SYSTEM has extensive control of the host; use it only as a last resort on this dedicated server, keep the setup files and task configuration administrator-controlled, and do not run it on a domain controller.
3. Run the setup script:
   ```powershell
   pwsh.exe -ExecutionPolicy Bypass -File .\Setup-AppServerEnvironment.ps1
   ```
   > **Required before the first scheduled run when using a non-SYSTEM account:** Grant the configured local user or gMSA the Windows **Log on as a batch job** right. In Local Security Policy, open **Local Policies > User Rights Assignment > Log on as a batch job** and add the specific task account. Confirm it is not included in **Deny log on as a batch job**; a deny assignment overrides the allow. If Group Policy manages these rights, update the controlling domain policy. Without this right, Task Scheduler can fail with `0x80070569` (`2147943785`). LocalSystem does not require this account logon right.
4. Confirm the script completes all tasks without errors:
   - Reuses existing `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users.Actions` installations under `-Scope AllUsers`, installing only modules that are missing there.
   - Creates the directory configured by `Audit.OutputDirectory`.
   - Reuses one valid matching certificate or generates a new 2-year self-signed RSA-2048 certificate in `Cert:\LocalMachine\My`, then exports `M365-TenantConfig-Audit.cer` to the configured output directory.
   - When applying the selected identity, creates or validates the account and grants non-SYSTEM identities access to the certificate private key and audit directory. Registers the scheduled task **`M365 Tenant Config Audit`** to run every 4 weeks if it does not already exist. Existing tasks are left unchanged by default.
5. Copy the **Certificate Thumbprint** printed in the console output.

> **Reruns:** The setup script restores the previous PSGallery trust setting after installing missing modules. If multiple valid certificates match the configured subject, it stops rather than choosing one unpredictably. If it creates a new certificate, upload the new `.cer` to Entra ID and update `Tenant.CertificateThumbprint` in `TenantConfigAudit.config.psd1` before the scheduled task runs. The exported `.cer` is overwritten with the selected certificate.
>
> An existing scheduled task is not overwritten by default. Review it first; set `AppServer.ReplaceExistingTask = $true` in `TenantConfigAudit.config.psd1` only if you intend to replace its action, trigger, principal, and settings.
>
> If a local account password is changed, update the task's stored credentials. One option is to set `AppServer.ReplaceExistingTask = $true` and rerun setup, entering the current password when prompted. Avoid leaving task replacement enabled for routine reruns.
>
> When switching task identities, explicitly enable task replacement. Setup grants key and folder permissions to the selected non-SYSTEM identity but does not automatically remove permissions previously granted to another identity. After verifying no other process uses the old identity, remove its obsolete certificate-key and folder ACL entries.

---

## Phase 4: Upload Public Certificate & Configure Audit Script

1. Copy `M365-TenantConfig-Audit.cer` from the configured output directory on the Application Server to your workstation.
2. In the **Microsoft Entra Admin Center**, return to **App registrations > M365-TenantConfig-Audit > Certificates & secrets > Certificates**.
3. Click **Upload certificate**, select `M365-TenantConfig-Audit.cer`, add a description (e.g., `AppServer-Cert-2026`), and click **Add**.
4. Update `Tenant.CertificateThumbprint` in the populated `TenantConfigAudit.config.psd1` with the thumbprint from Phase 3.
5. Place both `Run-TenantConfigAudit.ps1` and `TenantConfigAudit.config.psd1` inside the configured output directory on the Application Server.

---

## Phase 5: Validation, Testing & Ongoing Operations

### 1. Manual End-to-End Test
Trigger the scheduled task manually on the Application Server to verify permissions, Graph query execution, CSV formatting, and email delivery:

```powershell
Start-ScheduledTask -TaskName "M365 Tenant Config Audit"
```

Run the separate user-activity review as needed:

```powershell
pwsh.exe -ExecutionPolicy Bypass -File .\Run-TenantUserConfigAudit.ps1 -ReviewDays 30
```

Use `-ReviewDays 90` for a quarterly Unified Audit Log review. The sign-in portion remains limited to the latest 30 days and actual tenant retention.

`Setup-AppServerEnvironment.ps1` registers only the tenant-configuration audit task. Create a separate Task Scheduler task for recurring user-activity reviews, using the approved audit service identity and the deployed script path.

*Note: Asynchronous Graph audit log queries typically take **2 to 10 minutes** to finish processing in Microsoft Purview before the CSV is downloaded and emailed.*

### 2. Verification Checklist
- [ ] **Local Log:** Confirm `AuditRun_YYYYMMDD_HHMMSS.log` in the configured output directory shows `[INFORMATION] Successfully emailed audit report`.
- [ ] **CSV Export:** Confirm `Graph_HumanAdmin_TenantConfig_Audit_YYYYMMDD_HHMMSS.csv` in the configured output directory is populated with human admin changes only, and review `Workload` with `AuditRecordType` for service and event-type context.
- [ ] **Change Details:** Review `Notes` for readable change summaries and resolved identity names; `ModifiedSettings` retains the raw property changes.
- [ ] **Conditional Access:** Confirm updated policy notes include the policy display name and the names of users added to or removed from its include/exclude lists.
- [ ] **Email Dashboard:** Confirm the email includes record counts by admin user, operation, and client IP.
- [ ] **User Activity:** Review `UserActivity_SOC_Review_*.csv`, checking each `FlagReasons` value and the sign-in coverage note before treating an event as suspicious.
- [ ] **Email Delivery:** Confirm the recipient mailbox (`Mail.RecipientAddress`) received the summary email with the CSV file attached.
- [ ] **Task History:** In **Task Scheduler**, confirm **Last Run Result** reads `The operation completed successfully (0x0)`.

### 3. Windows Event Viewer Monitoring Reference
All runs log structured events to **Event Viewer > Windows Logs > Application** under Source **`M365TenantConfigAudit`**:

| Event ID | Level | Description & Action |
| :--- | :--- | :--- |
| **1001** | Information | Scheduled audit job initialized and authenticated to Microsoft Graph. |
| **1002** | Information | Graph query succeeded, CSV exported to the configured `Audit.OutputDirectory`, and email delivered. |
| **1099** | Error | Fatal error occurred (certificate mismatch, Graph timeout, or `Mail.Send` failure). Inspect the event message or `AuditRun_*.log` in the configured output directory. |

### 4. Certificate Renewal Reminder (Every 2 Years)
The self-signed certificate expires **2 years** from creation. Before expiration:
1. Run `New-SelfSignedCertificate` in `Cert:\LocalMachine\My` on the Application Server and export the new `.cer` file.
2. Upload the new `.cer` to **Entra ID > App registrations > M365-TenantConfig-Audit > Certificates & secrets**.
3. Update `Tenant.CertificateThumbprint` in the `TenantConfigAudit.config.psd1` copy beside the audit script, in the configured output directory, and delete the expired certificate.
4. Rerunning `Setup-AppServerEnvironment.ps1` reuses a valid certificate for this subject instead of creating a duplicate certificate.
