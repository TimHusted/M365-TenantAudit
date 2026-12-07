<#
.SYNOPSIS
    Automated 180-day Microsoft 365 Tenant Configuration Audit via Microsoft Graph API.
.VERSION
    2.2.0
.DESCRIPTION
    Queries the Unified Audit Log asynchronously for tenant-wide configuration changes across
    Exchange, Entra ID, SharePoint, Teams, Purview DLP, and Power Platform DLP. Filters out
    automated Microsoft system accounts, exports human admin changes to CSV, emails the report
    via Microsoft Graph, and logs execution status to a local file and Windows Event Viewer.
.NOTES
    Runtime: PowerShell 7+ (pwsh.exe)
    Required Graph App Permissions: AuditLogsQuery.Read.All, Mail.Send
#>

#Requires -Version 7.0
$ErrorActionPreference = "Stop"
$ScriptVersion = "2.2.0"

# ==============================================================================
# 1. LOAD SHARED CONFIGURATION
# ==============================================================================
$ConfigPath = Join-Path $PSScriptRoot "TenantConfigAudit.config.psd1"
if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    throw "Configuration file not found: $ConfigPath. Copy TenantConfigAudit.config.example.psd1 to TenantConfigAudit.config.psd1 and populate it."
}

try {
    $Config = Import-PowerShellDataFile -Path $ConfigPath -ErrorAction Stop
}
catch {
    throw "Could not load configuration file '$ConfigPath': $($_.Exception.Message)"
}

$TenantId              = [string]$Config.Tenant.TenantId
$ClientId              = [string]$Config.Tenant.ClientId
$CertificateThumbprint = [string]$Config.Tenant.CertificateThumbprint
$SenderUPN             = [string]$Config.Mail.SenderAddress
$RecipientUPN          = [string]$Config.Mail.RecipientAddress
$OutputDir             = [string]$Config.Audit.OutputDirectory
$LogRetentionDays      = [int]$Config.Audit.LogRetentionDays
$EventSource           = [string]$Config.Audit.EventSource

$RequiredConfigValues = @{
    "Tenant.TenantId"              = $TenantId
    "Tenant.ClientId"              = $ClientId
    "Tenant.CertificateThumbprint" = $CertificateThumbprint
    "Mail.SenderAddress"            = $SenderUPN
    "Mail.RecipientAddress"         = $RecipientUPN
    "Audit.OutputDirectory"         = $OutputDir
    "Audit.EventSource"             = $EventSource
}
$MissingConfigValues = @($RequiredConfigValues.GetEnumerator() | Where-Object { [string]::IsNullOrWhiteSpace($_.Value) })
if ($MissingConfigValues.Count -gt 0) {
    throw "Missing required configuration values: $($MissingConfigValues.Key -join ', ')."
}

$ParsedGuid = [guid]::Empty
if (-not [guid]::TryParse($TenantId, [ref]$ParsedGuid) -or -not [guid]::TryParse($ClientId, [ref]$ParsedGuid)) {
    throw "Tenant.TenantId and Tenant.ClientId must be valid GUIDs."
}
if ($CertificateThumbprint -notmatch '^[A-Fa-f0-9]{40}$') {
    throw "Tenant.CertificateThumbprint must be a 40-character hexadecimal certificate thumbprint."
}
if ($LogRetentionDays -lt 1) {
    throw "Audit.LogRetentionDays must be a positive number."
}

# ==============================================================================
# 2. LOGGING HELPER (LOCAL FILE + WINDOWS EVENT VIEWER)
# ==============================================================================
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$RunTimestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
$LogFilePath  = Join-Path $OutputDir "AuditRun_$RunTimestamp.log"

# Register custom Event Log source if running with administrative privileges
try {
    if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
        New-EventLog -LogName "Application" -Source $EventSource
    }
    $EventLogAvailable = $true
}
catch {
    $EventLogAvailable = $false
}

function Write-AuditLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("Information", "Warning", "Error")][string]$Level = "Information",
        [int]$EventId = 1000
    )

    $FormattedLine = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$($Level.ToUpper())] $Message"
    Add-Content -Path $LogFilePath -Value $FormattedLine
    Write-Output $FormattedLine

    if ($EventLogAvailable) {
        $EntryType = [System.Diagnostics.EventLogEntryType]::$Level
        Write-EventLog -LogName "Application" -Source $EventSource -EventId $EventId -EntryType $EntryType -Message $Message
    }
}

function ConvertTo-AuditNotes {
    param(
        [string]$Operation,
        [object[]]$ModifiedProperties
    )

    $Changes = @(
        foreach ($Property in $ModifiedProperties) {
            $PropertyName = ([string]$Property.Name -replace '^[^.]+\.', '') -replace '([a-z0-9])([A-Z])', '$1 $2'
            $OldValue = ([string]$Property.OldValue).Trim()
            $NewValue = ([string]$Property.NewValue).Trim()
            $HasOldValue = -not [string]::IsNullOrWhiteSpace($OldValue) -and $OldValue -ne "[]"
            $HasNewValue = -not [string]::IsNullOrWhiteSpace($NewValue) -and $NewValue -ne "[]"

            if ($HasOldValue -and $HasNewValue) {
                if ($OldValue -cne $NewValue) {
                    "$PropertyName changed from '$OldValue' to '$NewValue'"
                }
            }
            elseif ($HasNewValue) {
                "$PropertyName set to '$NewValue'"
            }
            elseif ($HasOldValue) {
                "$PropertyName cleared (was '$OldValue')"
            }
        }
    )

    $DisplayNameProperty = $ModifiedProperties |
        Where-Object { $_.Name -ieq "Policy.DisplayName" } |
        Select-Object -First 1
    $PolicyName = [string]$DisplayNameProperty.NewValue
    if ([string]::IsNullOrWhiteSpace($PolicyName) -or $PolicyName -eq "[]") {
        $PolicyName = [string]$DisplayNameProperty.OldValue
    }

    if (-not [string]::IsNullOrWhiteSpace($PolicyName)) {
        if ($Operation -match '^(Add|Create|New)') {
            $Action = "Created"
        }
        elseif ($Operation -match '^(Delete|Remove)') {
            $Action = "Deleted"
        }
        elseif ($Operation -match '^(Update|Set)') {
            $Action = "Updated"
        }
        else {
            $Action = "Changed"
        }

        $Summary = "$Action policy '$PolicyName'"
        $Metadata = @()
        $PolicyTypeProperty = $ModifiedProperties |
            Where-Object { $_.Name -ieq "Policy.PolicyType" } |
            Select-Object -First 1
        $PolicyType = [string]$PolicyTypeProperty.NewValue
        if ([string]::IsNullOrWhiteSpace($PolicyType) -or $PolicyType -eq "[]") {
            $PolicyType = [string]$PolicyTypeProperty.OldValue
        }
        if (-not [string]::IsNullOrWhiteSpace($PolicyType) -and $PolicyType -ne "[]") {
            $Metadata += "type $PolicyType"
        }

        $ObjectIdProperty = $ModifiedProperties |
            Where-Object { $_.Name -ieq "Policy.ObjectID" } |
            Select-Object -First 1
        $ObjectId = [string]$ObjectIdProperty.NewValue
        if ([string]::IsNullOrWhiteSpace($ObjectId) -or $ObjectId -eq "[]") {
            $ObjectId = [string]$ObjectIdProperty.OldValue
        }
        if (-not [string]::IsNullOrWhiteSpace($ObjectId) -and $ObjectId -ne "[]") {
            $Metadata += "ID $ObjectId"
        }

        if ($Metadata.Count -gt 0) {
            $Summary += " ($($Metadata -join '; '))"
        }
        if ($Action -eq "Updated" -and $Changes.Count -gt 0) {
            return "$Summary. $($Changes -join '; ')."
        }
        return "$Summary."
    }

    return $Changes -join "; "
}

# ==============================================================================
# 3. MAIN EXECUTION BLOCK
# ==============================================================================
try {
    Write-AuditLog -Message "Starting M365 Tenant Configuration Audit job." -EventId 1001

    # Import required modules explicitly for Scheduled Task reliability
    Import-Module Microsoft.Graph.Authentication
    Import-Module Microsoft.Graph.Users.Actions

    # Authenticate non-interactively via LocalMachine Certificate
    Write-AuditLog -Message "Authenticating to Microsoft Graph (ClientId: $ClientId)..."
    Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -NoWelcome

    # Define tenant-wide configuration operations across all core M365 workloads
    $TargetOperations = @(
        # --- Core Exchange Organization & Transport ---
        "Set-OrganizationConfig",
        "Set-TransportConfig",
        "New-TransportRule", "Set-TransportRule", "Remove-TransportRule",
        "New-InboundConnector", "Set-InboundConnector", "Remove-InboundConnector",
        "New-OutboundConnector", "Set-OutboundConnector", "Remove-OutboundConnector",
        "New-AcceptedDomain", "Set-AcceptedDomain", "Remove-AcceptedDomain",
        "New-RemoteDomain", "Set-RemoteDomain", "Remove-RemoteDomain",
        "Set-OwaMailboxPolicy",
        "Set-CASMailboxPlan",

        # --- Defender for Office 365 / Anti-Spam & Malware ---
        "Set-MalwareFilterPolicy", "Set-MalwareFilterRule",
        "Set-HostedContentFilterPolicy", "Set-HostedContentFilterRule",
        "Set-HostedOutboundSpamFilterPolicy",
        "Set-SafeAttachmentPolicy", "Set-SafeLinksPolicy",
        "New-DkimSigningConfig", "Set-DkimSigningConfig",

        # --- Microsoft 365 / Entra ID Tenant-Wide Settings ---
        "Update organization settings",
        "Update company information",
        "Set domain authentication",
        "Add verified domain", "Remove verified domain",
        "Update policy",
        "Add policy", "Delete policy",
        "Set authorization policy",
        "Update security defaults policy",

        # --- SharePoint & OneDrive Tenant-Wide Settings ---
        "Set-SPOTenant",
        "Set-SPOTenantSyncClientRestriction",
        "SharingPolicyChanged",
        "CompanyWideSharingLinksPolicyChanged",
        "DefaultShareLinkTypeChanged",
        "DefaultShareLinkPermissionChanged",
        "AnonymousLinkExpirationPolicyChanged",
        "ExternalUserExpirationPolicyChanged",
        "AllowedDomainListForSyncClientChanged",
        "SiteCollectionAdminAdded", "SiteCollectionAdminRemoved",

        # --- Microsoft Teams Tenant-Wide Policies & Settings ---
        "TeamsAdminAction",
        "Set-CsTeamsMeetingPolicy", "New-CsTeamsMeetingPolicy", "Remove-CsTeamsMeetingPolicy",
        "Set-CsTeamsMessagingPolicy", "New-CsTeamsMessagingPolicy",
        "Set-CsTeamsCallingPolicy", "New-CsTeamsCallingPolicy",
        "Set-CsTenantFederationConfiguration",
        "Set-CsTeamsClientConfiguration",
        "Set-CsTeamsAppPermissionPolicy",
        "Set-CsTeamsAppSetupPolicy",
        "Set-CsTeamsGuestMeetingConfiguration",
        "Set-CsTeamsGuestMessagingConfiguration",
        "Set-CsTeamsGuestCallingConfiguration",

        # --- Microsoft Purview DLP Policies & Rules ---
        "New-DlpCompliancePolicy", "Set-DlpCompliancePolicy", "Remove-DlpCompliancePolicy",
        "New-DlpComplianceRule", "Set-DlpComplianceRule", "Remove-DlpComplianceRule",
        "New-DlpKeywordDictionary", "Set-DlpKeywordDictionary", "Remove-DlpKeywordDictionary",

        # --- Power Platform DLP / Connector Blocking Policies ---
        "GovernanceApiPolicyOperation",
        "CreateDlpPolicy", "UpdateDlpPolicy", "DeleteDlpPolicy"
    )

    # Submit asynchronous 180-day search query
    $End   = (Get-Date).ToUniversalTime()
    $Start = $End.AddDays(-180)

    $QueryParams = @{
        "@odata.type"       = "#microsoft.graph.security.auditLogQuery"
        displayName         = "Scheduled_TenantConfig_Audit_$($End.ToString('yyyyMMdd_HHmm'))"
        filterStartDateTime = $Start.ToString("yyyy-MM-ddTHH:mm:ssZ")
        filterEndDateTime   = $End.ToString("yyyy-MM-ddTHH:mm:ssZ")
        operationFilters    = $TargetOperations
    }

    Write-AuditLog -Message "Submitting Graph API audit query for UTC range $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd'))..."
    # Use Invoke-MgGraphRequest so the audit submission does not depend on SDK cmdlets
    # that may not be exported by all Microsoft.Graph.Security module releases.
    $SearchJob = Invoke-MgGraphRequest -Method POST `
        -Uri "https://graph.microsoft.com/v1.0/security/auditLog/queries" `
        -Body $QueryParams
    Write-AuditLog -Message "Audit query created (Job ID: $($SearchJob.Id)). Polling for completion..."

    # Poll every 20 seconds (up to 30 minutes max)
    $MaxAttempts = 90
    $Attempt     = 0
    do {
        Start-Sleep -Seconds 20
        $Attempt++
        $JobStatus = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/security/auditLog/queries/$($SearchJob.Id)"
    } while ($JobStatus.Status -in @("notStarted", "running") -and $Attempt -lt $MaxAttempts)

    if ($JobStatus.Status -ne "succeeded") {
        throw "Graph audit log query failed or timed out. Final status: $($JobStatus.Status) after $Attempt polling attempts."
    }

    Write-AuditLog -Message "Audit query succeeded. Downloading records..."

    # Retrieve all matching records via @odata.nextLink pagination
    $RawRecords = @()
    $Uri = "https://graph.microsoft.com/v1.0/security/auditLog/queries/$($SearchJob.Id)/records"

    do {
        $Response = Invoke-MgGraphRequest -Method GET -Uri $Uri
        if ($Response.value) { $RawRecords += $Response.value }
        $Uri = $Response.'@odata.nextLink'
    } while ($Uri)

    Write-AuditLog -Message "Retrieved $($RawRecords.Count) total raw records. Filtering out system accounts and parsing changes..."

    # Filter out built-in Microsoft system & service principal accounts
    $SystemAccountPattern = '^(app@sharepoint|NT AUTHORITY\\SYSTEM|Microsoft Substrate Management|S-1-5-18|ServicePrincipal_|On-Premises Directory Synchronization|.*@.*\.onmicrosoft\.com\s*\(Service\)|Microsoft\s+.*Service|.*-app@.*|.*_app@.*)$'

    $ParsedReport = @($RawRecords |
        Sort-Object id -Unique |
        Where-Object {
            $_.userType -notin @("system", "application", "servicePrincipal", "systemPolicy") -and
            $_.userPrincipalName -and
            $_.userPrincipalName -notmatch $SystemAccountPattern -and
            $_.userPrincipalName -match '@'
        } |
        ForEach-Object {
            $Record = $_
            $Data = $Record.auditData
            $Details = ""
            $Notes = ""

            if ($Data.Parameters) {
                $Details = ($Data.Parameters | ForEach-Object { "$($_.Name): $($_.Value)" }) -join " | "
                $Notes = $Details
            }
            elseif ($Data.ModifiedProperties) {
                $Details = ($Data.ModifiedProperties | ForEach-Object {
                    "$($_.Name): [$($_.OldValue)] -> [$($_.NewValue)]"
                }) -join " | "
                $Notes = ConvertTo-AuditNotes -Operation $Record.operation -ModifiedProperties @($Data.ModifiedProperties)
            }
            elseif ($Data.PropertyCollection) {
                $Details = ($Data.PropertyCollection | Where-Object {
                    $_.Name -match "operation_name|resource\.id|activity\.name|environment"
                } | ForEach-Object { "$($_.Name): $($_.Value)" }) -join " | "
                $Notes = $Details
            }
            elseif ($Data.NewValue -or $Data.OldValue) {
                $Details = "OldValue: [$($Data.OldValue)] -> NewValue: [$($Data.NewValue)]"
                $Notes = $Details
            }
            elseif ($Data.CmdletName) {
                $Details = "Cmdlet: $($Data.CmdletName) | Args: $($Data.CmdletParameters | ConvertTo-Json -Compress)"
                $Notes = $Details
            }

            [PSCustomObject]@{
                TimestampUTC     = ([datetime]$Record.createdDateTime).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
                Workload         = $Record.recordType
                AdminUser        = $Record.userPrincipalName
                UserType         = $Record.userType
                ClientIP         = $Data.ClientIP
                Operation        = $Record.operation
                TargetObject     = $Data.ObjectId
                ModifiedSettings = $Details
                ResultStatus     = $Data.ResultStatus
                Notes            = $Notes
            }
        }
    )

    # Export CSV report. Creating the file explicitly also guarantees an attachment for zero-result runs.
    $ReportDate = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $ExportPath = Join-Path $OutputDir "Graph_HumanAdmin_TenantConfig_Audit_$ReportDate.csv"
    if ($ParsedReport.Count -gt 0) {
        $ParsedReport | Sort-Object TimestampUTC -Descending | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
    }
    else {
        '"TimestampUTC","Workload","AdminUser","UserType","ClientIP","Operation","TargetObject","ModifiedSettings","ResultStatus","Notes"' |
            Set-Content -Path $ExportPath -Encoding utf8
    }

    Write-AuditLog -Message "Exported $($ParsedReport.Count) human admin configuration changes to $ExportPath."

    # Build HTML email body cleanly as an array of strings
    $HtmlBody = @(
        "<p>The scheduled 180-day Microsoft 365 tenant configuration audit has completed on <strong>$($env:COMPUTERNAME)</strong>.</p>"
        "<ul>"
        "  <li><strong>Period Covered (UTC):</strong> $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd'))</li>"
        "  <li><strong>Human Admin Changes Detected:</strong> $($ParsedReport.Count)</li>"
        "  <li><strong>Local Archive Path:</strong> $ExportPath</li>"
        "</ul>"
        "<p>Please review the attached CSV file against your change management log to verify that all modifications were authorized.</p>"
    ) -join "`n"

    # Email the CSV report via Microsoft Graph
    $FileName  = [System.IO.Path]::GetFileName($ExportPath)
    $CsvLength = (Get-Item -LiteralPath $ExportPath).Length
    $MaxAttachmentBytes = 3MB
    $Attachments = @()

    if ($CsvLength -le $MaxAttachmentBytes) {
        $CsvBytes  = [System.IO.File]::ReadAllBytes($ExportPath)
        $CsvBase64 = [System.Convert]::ToBase64String($CsvBytes)
        $Attachments = @(
            @{
                "@odata.type" = "#microsoft.graph.fileAttachment"
                Name          = $FileName
                ContentType   = "text/csv"
                ContentBytes  = $CsvBase64
            }
        )
    }
    else {
        $HtmlBody += "<p><strong>Note:</strong> The CSV is $([Math]::Round($CsvLength / 1MB, 2)) MB and was not attached because it exceeds the 3 MB email attachment threshold. Retrieve it from the local archive path.</p>"
        Write-AuditLog -Message "CSV size ($CsvLength bytes) exceeds email attachment limit; sending summary without attachment." -Level "Warning"
    }

    $EmailParams = @{
        Message = @{
            Subject = "M365 Tenant Configuration Audit Report ($ReportDate) - $($ParsedReport.Count) Changes Found"
            Body    = @{
                ContentType = "HTML"
                Content     = $HtmlBody
            }
            ToRecipients = @(
                @{
                    EmailAddress = @{
                        Address = $RecipientUPN
                    }
                }
            )
            Attachments = $Attachments
        }
        SaveToSentItems = $false
    }

    Send-MgUserMail -UserId $SenderUPN -BodyParameter $EmailParams
    Write-AuditLog -Message "Successfully emailed audit report to $RecipientUPN." -EventId 1002

    # Clean up old local CSVs and log files beyond retention threshold
    $CutoffDate = (Get-Date).AddDays(-$LogRetentionDays)
    Get-ChildItem -Path $OutputDir -File -Include "*.csv", "*.log" -Recurse |
        Where-Object { $_.LastWriteTime -lt $CutoffDate } |
        Remove-Item -Force
}
catch {
    $ErrorMessage = "M365 Tenant Config Audit failed: $($_.Exception.Message)`nStackTrace: $($_.ScriptStackTrace)"
    Write-AuditLog -Message $ErrorMessage -Level "Error" -EventId 1099
    exit 1
}
finally {
    if ((Get-Command Get-MgContext -ErrorAction SilentlyContinue) -and (Get-MgContext)) {
        Disconnect-MgGraph | Out-Null
    }
}
