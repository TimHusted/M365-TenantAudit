# Copy this file to TenantConfigAudit.config.psd1 and populate the values.
# Keep the populated file beside each script that runs; Run-TenantConfigAudit.ps1
# also needs a copy in its working directory. The populated file is Git-ignored.
# Do not put passwords or private keys in this file.
@{
    # Tenant and app-registration identifiers used for app-only Graph auth by
    # Run-TenantConfigAudit.ps1. ClientId is also used by
    # Setup-ExchangeAuditMailbox.ps1 when restricting the app's mailbox access.
    Tenant = @{
        # Microsoft Entra tenant (directory) ID.
        TenantId              = "SET-TENANT-GUID"
        # Application (client) ID of the Entra app registration.
        ClientId              = "SET-APPLICATION-CLIENT-GUID"
        # Thumbprint of the certificate in Cert:\LocalMachine\My on the app server.
        # Run-TenantConfigAudit.ps1 uses it to find the private key for Graph auth.
        CertificateThumbprint = "SET-CERTIFICATE-THUMBPRINT"
    }

    # Mail addresses used by Run-TenantConfigAudit.ps1; SenderAddress is also
    # used by Setup-ExchangeAuditMailbox.ps1 to create/check the sender mailbox.
    Mail = @{
        # Shared mailbox address used as the From address for the audit report.
        SenderAddress    = "m365-audit@yourdomain.com"
        # Destination for the audit report email.
        RecipientAddress = "secops@yourdomain.com"
    }

    # Exchange mailbox and mail-enabled security-group settings consumed by
    # Setup-ExchangeAuditMailbox.ps1.
    Exchange = @{
        # Display name and alias for the shared audit sender mailbox.
        MailboxName       = "M365 Tenant Audit"
        MailboxAlias      = "m365-audit"
        # Group granted Send As rights on the mailbox.
        SecurityGroupName = "SG-M365Audit-Senders"
        # Primary SMTP address of that mail-enabled security group.
        SecurityGroupSmtp = "sg-m365audit-senders@yourdomain.com"
    }

    # Paths and logging/retention settings used by Run-TenantConfigAudit.ps1.
    # OutputDirectory is also used by Setup-AppServerEnvironment.ps1 for the
    # audit folder and exported public certificate.
    Audit = @{
        # Runtime CSV/log directory; deploy Run-TenantConfigAudit.ps1 and its
        # populated config here on the app server.
        OutputDirectory = "C:\AuditLogs"
        # Number of days to retain generated CSV and log files.
        LogRetentionDays = 365
        # Windows Event Log source name used for audit-run events.
        EventSource      = "M365TenantConfigAudit"
    }

    # App-server certificate and scheduled-task setup options consumed by
    # Setup-AppServerEnvironment.ps1.
    AppServer = @{
        # Subject used to find/reuse or create the LocalMachine certificate.
        CertificateSubject       = "CN=M365-TenantConfig-Audit"
        # Validity period for a newly created certificate (1-10 years).
        CertificateValidityYears = 2
        # Register the scheduled task. Set to $false to configure prerequisites
        # without registering a task (for manual task configuration).
        RegisterTask             = $true
        # Existing tasks are not changed by default. Set to $true only when
        # intentionally replacing the task's action, trigger, identity/settings.
        ReplaceExistingTask      = $false
        # Supported values: "LocalUser" (default/least privilege), "gMSA", or
        # "SYSTEM". SYSTEM requires AllowLocalSystem = $true below.
        TaskAccountType          = "LocalUser"
        # Local account name created/reused when TaskAccountType is "LocalUser".
        # Setup prompts for its password; the password is never stored in config.
        TaskLocalAccountName     = "M365TenantAuditSvc"
        # DOMAIN\AccountName$ for a gMSA; ignored for LocalUser and SYSTEM.
        TaskServiceAccount       = ""
        # Explicit security-review acknowledgement required for LocalSystem.
        # Keep false unless SYSTEM is approved as a last resort on this app server.
        AllowLocalSystem         = $false
        # Name of the scheduled task created/replaced by setup.
        TaskName                 = "M365 Tenant Config Audit"
    }
}
