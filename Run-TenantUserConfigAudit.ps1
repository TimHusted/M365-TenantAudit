<#
.SYNOPSIS
    Collects user activity and emits explainable SOC review flags.
.VERSION
    1.0.0
.DESCRIPTION
    Collects Entra sign-ins and selected Microsoft 365 Unified Audit Log activities.
    Flags are deterministic review indicators, not conclusions that activity is malicious.
.NOTES
    Runtime: PowerShell 7+ (pwsh.exe)
    Required Graph App Permissions: AuditLog.Read.All, AuditLogsQuery.Read.All, Mail.Send
#>

#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateRange(1, 180)]
    [int]$ReviewDays = 30
)

$ErrorActionPreference = "Stop"
$ScriptVersion = "1.0.0"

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

$RequiredConfigValues = @{
    "Tenant.TenantId"              = $TenantId
    "Tenant.ClientId"              = $ClientId
    "Tenant.CertificateThumbprint" = $CertificateThumbprint
    "Mail.SenderAddress"            = $SenderUPN
    "Mail.RecipientAddress"         = $RecipientUPN
    "Audit.OutputDirectory"         = $OutputDir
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

if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$RunTimestamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
$LogFilePath = Join-Path $OutputDir "UserActivity_Run_$RunTimestamp.log"

function Write-UserActivityLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("Information", "Warning", "Error")][string]$Level = "Information"
    )

    $Line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$($Level.ToUpper())] $Message"
    Add-Content -LiteralPath $LogFilePath -Value $Line
    Write-Output $Line
}

function ConvertTo-UserActivityWorkload {
    param([object]$Record, [object]$AuditData)

    foreach ($Candidate in @($Record.service, $AuditData.Workload, $AuditData.Service)) {
        $Value = [string]$Candidate
        if (-not [string]::IsNullOrWhiteSpace($Value)) { return $Value }
    }

    $RecordType = [string]$Record.auditLogRecordType
    if ([string]::IsNullOrWhiteSpace($RecordType)) { $RecordType = [string]$Record.recordType }
    switch -Regex ($RecordType) {
        '^Exchange' { return "Exchange" }
        '^SharePoint' { return "SharePoint" }
        '^OneDrive' { return "OneDrive" }
        '^(AzureActiveDirectory|Entra)' { return "Entra ID" }
        '^(MicrosoftTeams|Teams)' { return "Teams" }
        '^(SecurityComplianceCenter|Compliance|Dlp)' { return "Purview" }
        '^(PowerApps|PowerPlatform)' { return "Power Platform" }
    }
    if (-not [string]::IsNullOrWhiteSpace($RecordType)) { return "Other ($RecordType)" }
    return "Unknown"
}

function ConvertTo-UserActivityDetails {
    param([object]$Value, [int]$MaxLength = 16000)

    if ($null -eq $Value) { return "" }
    $Text = ConvertTo-Json -InputObject $Value -Compress -Depth 12
    if ($Text.Length -gt $MaxLength) {
        return $Text.Substring(0, $MaxLength) + "... [truncated]"
    }
    return $Text
}

function Add-UserActivityFlag {
    param(
        [Parameter(Mandatory = $true)][object]$Event,
        [Parameter(Mandatory = $true)][ValidateSet("Low", "Medium", "High")][string]$Severity,
        [Parameter(Mandatory = $true)][string]$Reason
    )

    $SeverityRank = @{ None = 0; Low = 1; Medium = 2; High = 3 }
    if ($SeverityRank[$Severity] -gt $SeverityRank[[string]$Event.FlagSeverity]) {
        $Event.FlagSeverity = $Severity
    }
    if ($Event.FlagReasons -eq "No configured flag conditions matched.") {
        $Event.FlagReasons = $Reason
    }
    elseif (@($Event.FlagReasons -split ' \| ') -notcontains $Reason) {
        $Event.FlagReasons += " | $Reason"
    }
}

function ConvertTo-UserActivityHtml {
    param([AllowEmptyString()][string]$Value)
    return [System.Net.WebUtility]::HtmlEncode($Value)
}

try {
    Write-UserActivityLog -Message "Starting user-activity SOC review (script version $ScriptVersion)."

    Import-Module Microsoft.Graph.Authentication
    Import-Module Microsoft.Graph.Users.Actions

    Write-UserActivityLog -Message "Authenticating to Microsoft Graph (ClientId: $ClientId)..."
    Connect-MgGraph -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -NoWelcome

    $End = [datetimeoffset]::UtcNow
    $Start = $End.AddDays(-$ReviewDays)
    $SignInWindowDays = [Math]::Min($ReviewDays, 30)
    $SignInStart = $End.AddDays(-$SignInWindowDays)
    if ($SignInStart -lt $Start) { $SignInStart = $Start }

    $Events = [System.Collections.Generic.List[object]]::new()
    $SignInRecords = [System.Collections.Generic.List[object]]::new()
    $SignInFilter = [uri]::EscapeDataString(
        "createdDateTime ge $($SignInStart.ToString('yyyy-MM-ddTHH:mm:ssZ')) and createdDateTime le $($End.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    )
    $SignInSelect = "id,createdDateTime,userDisplayName,userPrincipalName,userId,appDisplayName,appId,ipAddress,location,status,riskLevelDuringSignIn,riskLevelAggregated,riskState,clientAppUsed,conditionalAccessStatus,isInteractive,deviceDetail"
    $Uri = "https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter=$SignInFilter&`$top=1000&`$select=$SignInSelect"

    Write-UserActivityLog -Message "Retrieving Entra sign-ins from $($SignInStart.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd')) UTC. Sign-in log retention is tenant-dependent."
    do {
        $Response = Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop
        foreach ($SignIn in @($Response.value)) {
            if ($null -ne $SignIn -and $SignIn.id) { $SignInRecords.Add($SignIn) }
        }
        $Uri = [string]$Response.'@odata.nextLink'
    } while (-not [string]::IsNullOrWhiteSpace($Uri))

    $SignInRecords = [System.Collections.Generic.List[object]]::new(@($SignInRecords | Sort-Object id -Unique))
    foreach ($SignIn in $SignInRecords) {
        $ErrorCode = 0
        if ($null -ne $SignIn.status.errorCode) { $ErrorCode = [int]$SignIn.status.errorCode }
        $Actor = [string]$SignIn.userPrincipalName
        if ([string]::IsNullOrWhiteSpace($Actor)) { $Actor = [string]$SignIn.userDisplayName }
        if ([string]::IsNullOrWhiteSpace($Actor)) { $Actor = [string]$SignIn.userId }

        $Event = [PSCustomObject]@{
            EventTimeUTC    = ([datetimeoffset]$SignIn.createdDateTime).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
            Source          = "Entra sign-in log"
            Workload        = "Entra ID"
            AuditRecordType = "SignIn"
            User            = $Actor
            UserType        = "User"
            Operation       = if ($SignIn.isInteractive) { "Interactive sign-in" } else { "Non-interactive sign-in" }
            Result          = if ($ErrorCode -eq 0) { "Success" } else { "Failure ($ErrorCode)" }
            ClientIP        = [string]$SignIn.ipAddress
            CountryOrRegion = [string]$SignIn.location.countryOrRegion
            App             = [string]$SignIn.appDisplayName
            Target          = [string]$SignIn.appDisplayName
            Details         = ConvertTo-UserActivityDetails -Value @{
                ErrorCode                 = $ErrorCode
                FailureReason             = $SignIn.status.failureReason
                RiskLevelDuringSignIn     = $SignIn.riskLevelDuringSignIn
                RiskLevelAggregated       = $SignIn.riskLevelAggregated
                RiskState                 = $SignIn.riskState
                ClientAppUsed             = $SignIn.clientAppUsed
                ConditionalAccessStatus   = $SignIn.conditionalAccessStatus
                Device                    = $SignIn.deviceDetail
            }
            FlagSeverity   = "None"
            FlagReasons    = "No configured flag conditions matched."
            EventId        = [string]$SignIn.id
        }

        $RiskLevel = [string]$SignIn.riskLevelDuringSignIn
        if ([string]::IsNullOrWhiteSpace($RiskLevel) -or $RiskLevel -in @("none", "hidden")) {
            $RiskLevel = [string]$SignIn.riskLevelAggregated
        }
        switch ($RiskLevel.ToLowerInvariant()) {
            "high" { Add-UserActivityFlag -Event $Event -Severity "High" -Reason "Microsoft Entra marked the sign-in risk level as high." }
            "medium" { Add-UserActivityFlag -Event $Event -Severity "Medium" -Reason "Microsoft Entra marked the sign-in risk level as medium." }
            "low" { Add-UserActivityFlag -Event $Event -Severity "Low" -Reason "Microsoft Entra marked the sign-in risk level as low." }
        }
        if ([string]$SignIn.riskState -eq "atRisk") {
            Add-UserActivityFlag -Event $Event -Severity "Medium" -Reason "Microsoft Entra reports the user or sign-in as at risk."
        }
        if ($ErrorCode -ne 0) {
            $FailureReason = [string]$SignIn.status.failureReason
            if ([string]::IsNullOrWhiteSpace($FailureReason)) { $FailureReason = "No failure reason supplied." }
            Add-UserActivityFlag -Event $Event -Severity "Low" -Reason "Sign-in failed with error code ${ErrorCode}: $FailureReason"
        }
        if ([string]$SignIn.clientAppUsed -match '^(Exchange ActiveSync|IMAP|MAPI|POP|POP3|SMTP|Authenticated SMTP|Other clients)$') {
            Add-UserActivityFlag -Event $Event -Severity "Medium" -Reason "Sign-in used a legacy mail client protocol: $($SignIn.clientAppUsed)."
        }

        $Events.Add($Event)
    }

    $FailureThreshold = 5
    $FailureWindow = [TimeSpan]::FromMinutes(15)
    $FailedSignIns = @($Events | Where-Object { $_.Source -eq "Entra sign-in log" -and $_.Result -like "Failure (*" })
    foreach ($Group in ($FailedSignIns | Group-Object -Property { "$($_.User)|$($_.ClientIP)" })) {
        $SortedFailures = @($Group.Group | Sort-Object EventTimeUTC)
        $WindowStartIndex = 0
        for ($Index = 0; $Index -lt $SortedFailures.Count; $Index++) {
            $CurrentTime = [datetimeoffset]::Parse($SortedFailures[$Index].EventTimeUTC)
            while ($CurrentTime - [datetimeoffset]::Parse($SortedFailures[$WindowStartIndex].EventTimeUTC) -gt $FailureWindow) {
                $WindowStartIndex++
            }
            if (($Index - $WindowStartIndex + 1) -ge $FailureThreshold) {
                for ($FlagIndex = $WindowStartIndex; $FlagIndex -le $Index; $FlagIndex++) {
                    Add-UserActivityFlag -Event $SortedFailures[$FlagIndex] -Severity "High" -Reason "At least $FailureThreshold failed sign-ins from this user and IP occurred within 15 minutes."
                }
            }
        }
    }

    $UserActivityOperations = @(
        "New-InboxRule", "Set-InboxRule", "UpdateInboxRules",
        "FileDownloaded", "FileDeleted",
        "AnonymousLinkCreated", "SharingSet", "SecureLinkCreated", "AddedToSecureLink",
        "Add member to role", "Remove member from role",
        "Add eligible member to role", "Remove eligible member from role",
        "Consent to application", "Add app role assignment to service principal",
        "Add service principal", "Add owner to service principal",
        "Add user", "Delete user", "Reset user password", "Change user password"
    )

    $AuditQueryParams = @{
        "@odata.type"       = "#microsoft.graph.security.auditLogQuery"
        displayName         = "Scheduled_UserActivity_Audit_$($End.ToString('yyyyMMdd_HHmm'))"
        filterStartDateTime = $Start.ToString("yyyy-MM-ddTHH:mm:ssZ")
        filterEndDateTime   = $End.ToString("yyyy-MM-ddTHH:mm:ssZ")
        operationFilters    = $UserActivityOperations
    }
    Write-UserActivityLog -Message "Submitting Unified Audit Log activity query for UTC range $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd'))..."
    $AuditQuery = Invoke-MgGraphRequest -Method POST `
        -Uri "https://graph.microsoft.com/v1.0/security/auditLog/queries" `
        -Body $AuditQueryParams -ErrorAction Stop

    $MaxAttempts = 90
    $Attempt = 0
    do {
        Start-Sleep -Seconds 20
        $Attempt++
        $AuditQueryStatus = Invoke-MgGraphRequest -Method GET `
            -Uri "https://graph.microsoft.com/v1.0/security/auditLog/queries/$($AuditQuery.Id)" -ErrorAction Stop
    } while ($AuditQueryStatus.Status -in @("notStarted", "running") -and $Attempt -lt $MaxAttempts)

    if ($AuditQueryStatus.Status -ne "succeeded") {
        throw "Unified Audit Log activity query failed or timed out. Final status: $($AuditQueryStatus.Status) after $Attempt polling attempts."
    }
    $AuditQueryTruncated = [bool]$AuditQueryStatus.isRecordCountLimitExceeded
    if ($AuditQueryTruncated) {
        Write-UserActivityLog -Message "Unified Audit Log query exceeded its record-count limit; this report may not contain all matching activity." -Level "Warning"
    }

    $AuditRecords = [System.Collections.Generic.List[object]]::new()
    $Uri = "https://graph.microsoft.com/v1.0/security/auditLog/queries/$($AuditQuery.Id)/records"
    do {
        $Response = Invoke-MgGraphRequest -Method GET -Uri $Uri -ErrorAction Stop
        foreach ($Record in @($Response.value)) {
            if ($null -ne $Record -and $Record.id) { $AuditRecords.Add($Record) }
        }
        $Uri = [string]$Response.'@odata.nextLink'
    } while (-not [string]::IsNullOrWhiteSpace($Uri))
    $AuditRecords = [System.Collections.Generic.List[object]]::new(@($AuditRecords | Sort-Object id -Unique))

    foreach ($Record in $AuditRecords) {
        $Data = $Record.auditData
        $Actor = [string]$Record.userPrincipalName
        if ([string]::IsNullOrWhiteSpace($Actor)) { $Actor = [string]$Record.userId }
        if ([string]::IsNullOrWhiteSpace($Actor)) { $Actor = [string]$Data.UserId }
        if ([string]::IsNullOrWhiteSpace($Actor)) { $Actor = "(unknown actor)" }

        $Event = [PSCustomObject]@{
            EventTimeUTC    = ([datetimeoffset]$Record.createdDateTime).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
            Source          = "Microsoft 365 Unified Audit Log"
            Workload        = ConvertTo-UserActivityWorkload -Record $Record -AuditData $Data
            AuditRecordType = [string]$Record.auditLogRecordType
            User            = $Actor
            UserType        = [string]$Record.userType
            Operation       = [string]$Record.operation
            Result          = [string]$Data.ResultStatus
            ClientIP        = if ($Data.ClientIP) { [string]$Data.ClientIP } else { [string]$Record.clientIp }
            CountryOrRegion = ""
            App             = [string]$Data.Application
            Target          = [string]$Data.ObjectId
            Details         = ConvertTo-UserActivityDetails -Value $Data
            FlagSeverity    = "None"
            FlagReasons     = "No configured flag conditions matched."
            EventId         = [string]$Record.id
        }

        $HighRiskOperations = @(
            "Add member to role", "Remove member from role",
            "Add eligible member to role", "Remove eligible member from role",
            "Consent to application", "Add app role assignment to service principal",
            "Add service principal", "Add owner to service principal",
            "Add user", "Delete user", "Reset user password", "Change user password"
        )
        if ($Event.Operation -in $HighRiskOperations) {
            Add-UserActivityFlag -Event $Event -Severity "High" -Reason "Security-relevant identity or application operation: $($Event.Operation)."
        }

        if ($Event.Operation -in @("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")) {
            Add-UserActivityFlag -Event $Event -Severity "Medium" -Reason "Mailbox inbox-rule configuration changed; review the rule conditions and actions."
            $ForwardParameters = @(
                foreach ($Parameter in @($Data.Parameters) + @($Data.CmdletParameters)) {
                    if ([string]$Parameter.Name -match '(?i)(ForwardTo|RedirectTo|ForwardAsAttachmentTo)' -and
                        -not [string]::IsNullOrWhiteSpace([string]$Parameter.Value)) {
                        "$($Parameter.Name)=$($Parameter.Value)"
                    }
                }
            )
            if ($ForwardParameters.Count -gt 0) {
                Add-UserActivityFlag -Event $Event -Severity "High" -Reason "Inbox rule contains a forwarding or redirect target: $($ForwardParameters -join ', ')."
            }
        }

        switch ($Event.Operation) {
            "AnonymousLinkCreated" {
                Add-UserActivityFlag -Event $Event -Severity "High" -Reason "An anonymous sharing link was created."
            }
            { $_ -in @("SharingSet", "SecureLinkCreated", "AddedToSecureLink") } {
                Add-UserActivityFlag -Event $Event -Severity "Medium" -Reason "External or link-based sharing permissions changed; review the target and access scope."
            }
        }

        $Events.Add($Event)
    }

    $VolumeThresholds = @{
        FileDownloaded = 100
        FileDeleted    = 50
    }
    $VolumeWindow = [TimeSpan]::FromMinutes(15)
    foreach ($Operation in $VolumeThresholds.Keys) {
        $MatchingEvents = @($Events | Where-Object { $_.Source -eq "Microsoft 365 Unified Audit Log" -and $_.Operation -eq $Operation })
        foreach ($Group in ($MatchingEvents | Group-Object -Property User)) {
            $SortedEvents = @($Group.Group | Sort-Object EventTimeUTC)
            $WindowStartIndex = 0
            $QualifyingWindowEvents = [System.Collections.Generic.HashSet[int]]::new()
            $MaxWindowCount = 0
            for ($Index = 0; $Index -lt $SortedEvents.Count; $Index++) {
                $CurrentTime = [datetimeoffset]::Parse($SortedEvents[$Index].EventTimeUTC)
                while ($CurrentTime - [datetimeoffset]::Parse($SortedEvents[$WindowStartIndex].EventTimeUTC) -gt $VolumeWindow) {
                    $WindowStartIndex++
                }
                $WindowCount = $Index - $WindowStartIndex + 1
                if ($WindowCount -ge $VolumeThresholds[$Operation]) {
                    $MaxWindowCount = [Math]::Max($MaxWindowCount, $WindowCount)
                    for ($FlagIndex = $WindowStartIndex; $FlagIndex -le $Index; $FlagIndex++) {
                        [void]$QualifyingWindowEvents.Add($FlagIndex)
                    }
                }
            }
            if ($QualifyingWindowEvents.Count -gt 0) {
                $Reason = "At least $($VolumeThresholds[$Operation]) $Operation events from this user occurred within 15 minutes (observed maximum: $MaxWindowCount)."
                foreach ($FlagIndex in $QualifyingWindowEvents) {
                    Add-UserActivityFlag -Event $SortedEvents[$FlagIndex] -Severity "High" -Reason $Reason
                }
            }
        }
    }

    $Events = @($Events | Sort-Object EventTimeUTC, User, Operation)
    $FlaggedEvents = @($Events | Where-Object { $_.FlagSeverity -ne "None" })
    $HighFlagCount = @($FlaggedEvents | Where-Object { $_.FlagSeverity -eq "High" }).Count
    $MediumFlagCount = @($FlaggedEvents | Where-Object { $_.FlagSeverity -eq "Medium" }).Count
    $LowFlagCount = @($FlaggedEvents | Where-Object { $_.FlagSeverity -eq "Low" }).Count

    $ReportDate = $RunTimestamp
    $ExportPath = Join-Path $OutputDir "UserActivity_SOC_Review_$ReportDate.csv"
    if ($Events.Count -gt 0) {
        $Events | Export-Csv -LiteralPath $ExportPath -NoTypeInformation -Encoding UTF8
    }
    else {
        '"EventTimeUTC","Source","Workload","AuditRecordType","User","UserType","Operation","Result","ClientIP","CountryOrRegion","App","Target","Details","FlagSeverity","FlagReasons","EventId"' |
            Set-Content -LiteralPath $ExportPath -Encoding utf8
    }

    Write-UserActivityLog -Message "Exported $($Events.Count) user-activity events; $($FlaggedEvents.Count) received one or more review flags."

    $CoverageNote = "Unified Audit Log: $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd')) UTC. Entra sign-ins queried from $($SignInStart.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd')) UTC; actual availability depends on tenant sign-in log retention."
    if ($AuditQueryTruncated) { $CoverageNote += " Unified Audit Log record limit was exceeded; results may be incomplete." }

    $HtmlBody = @(
        "<p>The user-activity SOC review has completed on <strong>$(ConvertTo-UserActivityHtml -Value $env:COMPUTERNAME)</strong>.</p>"
        "<ul>"
        "  <li><strong>Review period (UTC):</strong> $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd'))</li>"
        "  <li><strong>Events exported:</strong> $($Events.Count)</li>"
        "  <li><strong>Flagged events:</strong> $($FlaggedEvents.Count) (High: $HighFlagCount, Medium: $MediumFlagCount, Low: $LowFlagCount)</li>"
        "  <li><strong>CSV archive:</strong> $(ConvertTo-UserActivityHtml -Value $ExportPath)</li>"
        "</ul>"
        "<p><strong>Coverage:</strong> $(ConvertTo-UserActivityHtml -Value $CoverageNote)</p>"
        "<p>Flags are explainable rule-based indicators for analyst review, not determinations of malicious activity. Review each row's FlagReasons and Details.</p>"
    ) -join "`n"

    $FileName = [System.IO.Path]::GetFileName($ExportPath)
    $CsvLength = (Get-Item -LiteralPath $ExportPath).Length
    $Attachments = @()
    if ($CsvLength -le 3MB) {
        $CsvBytes = [System.IO.File]::ReadAllBytes($ExportPath)
        $Attachments = @(
            @{
                "@odata.type" = "#microsoft.graph.fileAttachment"
                Name          = $FileName
                ContentType   = "text/csv"
                ContentBytes  = [System.Convert]::ToBase64String($CsvBytes)
            }
        )
    }
    else {
        $HtmlBody += "<p><strong>Attachment omitted:</strong> The CSV exceeds the 3 MB email attachment threshold. Retrieve it from the local archive path.</p>"
        Write-UserActivityLog -Message "CSV size ($CsvLength bytes) exceeds email attachment limit; sending summary without attachment." -Level "Warning"
    }

    $EmailParams = @{
        Message = @{
            Subject = "M365 User Activity SOC Review ($ReportDate) - $($FlaggedEvents.Count) Flagged Events"
            Body = @{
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
    Write-UserActivityLog -Message "Successfully emailed user-activity SOC review to $RecipientUPN."

    $CutoffDate = (Get-Date).AddDays(-$LogRetentionDays)
    Get-ChildItem -LiteralPath $OutputDir -File |
        Where-Object {
            $_.Name -match '^UserActivity_(Run|SOC_Review)_.*\.(csv|log)$' -and
            $_.LastWriteTime -lt $CutoffDate
        } |
        Remove-Item -Force
}
catch {
    $ErrorMessage = "M365 user-activity SOC review failed: $($_.Exception.Message)`nStackTrace: $($_.ScriptStackTrace)"
    Write-UserActivityLog -Message $ErrorMessage -Level "Error"
    exit 1
}
finally {
    if ((Get-Command Get-MgContext -ErrorAction SilentlyContinue) -and (Get-MgContext)) {
        Disconnect-MgGraph | Out-Null
    }
}
