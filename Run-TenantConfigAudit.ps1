<#
.SYNOPSIS
    Automated 180-day Microsoft 365 Tenant Configuration Audit via Microsoft Graph API.
.VERSION
    2.6.2
.DESCRIPTION
    Queries the Unified Audit Log asynchronously for tenant-wide configuration changes across
    Exchange, Entra ID, SharePoint, Teams, Purview DLP, and Power Platform DLP. Filters out
    automated Microsoft system accounts, exports human admin changes to CSV, emails the report
    via Microsoft Graph, and logs execution status to a local file and Windows Event Viewer.
.NOTES
    Runtime: PowerShell 7+ (pwsh.exe)
    Required Graph App Permissions: AuditLogsQuery.Read.All, Directory.Read.All, Policy.Read.All, Mail.Send
#>

#Requires -Version 7.0
$ErrorActionPreference = "Stop"
$ScriptVersion = "2.6.2"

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

function ConvertFrom-AuditPolicyDetail {
    param([object]$Value)

    $CurrentValue = $Value
    for ($Attempt = 0; $Attempt -lt 6; $Attempt++) {
        if ($CurrentValue -is [string]) {
            if ([string]::IsNullOrWhiteSpace($CurrentValue)) { return $null }
            try {
                $CurrentValue = ConvertFrom-Json -InputObject $CurrentValue -AsHashtable -ErrorAction Stop
                continue
            }
            catch {
                return $null
            }
        }

        if ($CurrentValue -is [System.Collections.IList]) {
            if ($CurrentValue.Count -ne 1) { return $null }
            $CurrentValue = $CurrentValue[0]
            continue
        }

        if ($CurrentValue -is [System.Collections.IDictionary] -and $CurrentValue.Conditions) {
            return $CurrentValue
        }
        return $null
    }

    return $null
}

function Get-AuditConditionalAccessUserSets {
    param([object]$PolicyDetail)

    $Detail = ConvertFrom-AuditPolicyDetail -Value $PolicyDetail
    if (-not $Detail -or -not $Detail.Conditions.Users) {
        return @{ Include = @(); Exclude = @() }
    }

    $UserSets = @{
        Include = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Exclude = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    $GuidPattern = '\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b'
    $Stack = [System.Collections.Stack]::new()
    $Stack.Push(@{ Value = $Detail.Conditions.Users; Scope = "" })

    while ($Stack.Count -gt 0) {
        $Frame = $Stack.Pop()
        if ($Frame.Value -is [System.Collections.IDictionary]) {
            foreach ($Key in $Frame.Value.Keys) {
                $Scope = [string]$Frame.Scope
                if ([string]$Key -match '^(?i)Include(Users)?$') { $Scope = "Include" }
                elseif ([string]$Key -match '^(?i)Exclude(Users)?$') { $Scope = "Exclude" }

                if ([string]$Key -ieq "Users" -or [string]$Key -match '^(?i)(IncludeUsers|ExcludeUsers)$') {
                    if ([string]::IsNullOrWhiteSpace($Scope)) { continue }
                    $Values = ConvertTo-AuditValueString -Value $Frame.Value[$Key]
                    foreach ($Match in [regex]::Matches($Values, $GuidPattern)) {
                        [void]$UserSets[$Scope].Add($Match.Value)
                    }
                }
                else {
                    $Stack.Push(@{ Value = $Frame.Value[$Key]; Scope = $Scope })
                }
            }
        }
        elseif ($Frame.Value -is [System.Collections.IEnumerable] -and $Frame.Value -isnot [string]) {
            foreach ($Item in $Frame.Value) {
                $Stack.Push(@{ Value = $Item; Scope = $Frame.Scope })
            }
        }
    }

    return @{
        Include = @($UserSets.Include)
        Exclude = @($UserSets.Exclude)
    }
}

function ConvertTo-AuditNotes {
    param(
        [string]$Operation,
        [object[]]$ModifiedProperties,
        [hashtable]$IdentityLookup = @{},
        [string]$TargetObject
    )

    $IdentityPropertyPattern = '(?i)(user|group|member|owner|identity|principal|assignee|delegate|role|objectid|directoryobject|target)'
    $Changes = @(
        foreach ($Property in $ModifiedProperties) {
            $PropertyName = ([string]$Property.Name -replace '^[^.]+\.', '') -creplace '([a-z0-9])([A-Z])', '$1 $2'
            $PropertyName = ($PropertyName -replace '[_.]', ' ').Trim()
            $OldValue = ConvertTo-AuditValueString -Value $Property.OldValue
            $NewValue = ConvertTo-AuditValueString -Value $Property.NewValue
            if ([string]::IsNullOrWhiteSpace($NewValue) -and $null -ne $Property.Value) {
                $NewValue = ConvertTo-AuditValueString -Value $Property.Value
            }

            if ($PropertyName -match $IdentityPropertyPattern) {
                $IdentityPattern = '\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b'
                $OldValue = [regex]::Replace($OldValue, $IdentityPattern, [System.Text.RegularExpressions.MatchEvaluator]{
                    param($Match)
                    if ($IdentityLookup.ContainsKey($Match.Value)) { return [string]$IdentityLookup[$Match.Value] }
                    return $Match.Value
                })
                $NewValue = [regex]::Replace($NewValue, $IdentityPattern, [System.Text.RegularExpressions.MatchEvaluator]{
                    param($Match)
                    if ($IdentityLookup.ContainsKey($Match.Value)) { return [string]$IdentityLookup[$Match.Value] }
                    return $Match.Value
                })
            }

            $HasOldValue = -not [string]::IsNullOrWhiteSpace($OldValue) -and $OldValue -ne "[]"
            $HasNewValue = -not [string]::IsNullOrWhiteSpace($NewValue) -and $NewValue -ne "[]"

            if ($HasOldValue -and $HasNewValue) {
                if ($OldValue -cne $NewValue) {
                    "Changed '$PropertyName' from '$OldValue' to '$NewValue'."
                }
            }
            elseif ($HasNewValue) {
                "Set '$PropertyName' to '$NewValue'."
            }
            elseif ($HasOldValue) {
                "Cleared '$PropertyName' (previous value: '$OldValue')."
            }
        }
    )

    if ($Operation -in @("New-TransportRule", "Set-TransportRule", "Remove-TransportRule")) {
        $NameProperty = $ModifiedProperties |
            Where-Object { $_.Name -ieq "Name" } |
            Select-Object -First 1
        $RuleName = ConvertTo-AuditValueString -Value $NameProperty.NewValue
        if ([string]::IsNullOrWhiteSpace($RuleName) -or $RuleName -eq "[]") {
            $RuleName = ConvertTo-AuditValueString -Value $NameProperty.OldValue
        }
        if ([string]::IsNullOrWhiteSpace($RuleName) -and $null -ne $NameProperty.Value) {
            $RuleName = ConvertTo-AuditValueString -Value $NameProperty.Value
        }
        if ([string]::IsNullOrWhiteSpace($RuleName) -or $RuleName -eq "[]") {
            $RuleName = $TargetObject
        }

        if (-not [string]::IsNullOrWhiteSpace($RuleName)) {
            $OtherChanges = @($Changes | Where-Object {
                $_ -notmatch "^(Set|Changed|Cleared) '(Identity|Name)'"
            })
            $Summary = "$Operation '$RuleName'."
            if ($OtherChanges.Count -gt 0) {
                return "$Summary $($OtherChanges -join ' ')"
            }
            return $Summary
        }
    }

    $PolicyDetailProperty = $ModifiedProperties |
        Where-Object { $_.Name -ieq "PolicyDetail" } |
        Select-Object -First 1
    $NewPolicyDetail = ConvertFrom-AuditPolicyDetail -Value $PolicyDetailProperty.NewValue
    if ($Operation -ieq "Update policy" -and $NewPolicyDetail -and $NewPolicyDetail.Conditions.Users) {
        $PolicyId = ""
        if ($TargetObject -match '^Policy_([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})$') {
            $PolicyId = $Matches[1]
        }
        $PolicyName = if ($PolicyId -and $IdentityLookup.ContainsKey($PolicyId)) {
            [string]$IdentityLookup[$PolicyId]
        }
        else {
            $TargetObject
        }
        if ([string]::IsNullOrWhiteSpace($PolicyName)) { $PolicyName = "unknown" }

        $OldUsers = Get-AuditConditionalAccessUserSets -PolicyDetail $PolicyDetailProperty.OldValue
        $NewUsers = Get-AuditConditionalAccessUserSets -PolicyDetail $PolicyDetailProperty.NewValue
        $UserChanges = @(
            foreach ($Scope in @("Include", "Exclude")) {
                $OldUserSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($UserId in $OldUsers[$Scope]) { [void]$OldUserSet.Add($UserId) }
                $NewUserSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($UserId in $NewUsers[$Scope]) { [void]$NewUserSet.Add($UserId) }

                $AddedUsers = @($NewUsers[$Scope] | Where-Object { -not $OldUserSet.Contains($_) })
                $RemovedUsers = @($OldUsers[$Scope] | Where-Object { -not $NewUserSet.Contains($_) })
                foreach ($Change in @(
                    [PSCustomObject]@{ Action = "added"; Users = $AddedUsers }
                    [PSCustomObject]@{ Action = "removed"; Users = $RemovedUsers }
                )) {
                    if ($Change.Users.Count -eq 0) { continue }
                    $UserNames = @(
                        foreach ($UserId in $Change.Users) {
                            if ($IdentityLookup.ContainsKey($UserId)) { [string]$IdentityLookup[$UserId] }
                            else { $UserId }
                        }
                    )
                    "$($Scope.ToLowerInvariant()) users $($Change.Action): $($UserNames -join ', ')."
                }
            }
        )

        $Summary = "Updated conditional access policy '$PolicyName'."
        if ($UserChanges.Count -gt 0) { return "$Summary $($UserChanges -join ' ')" }
        return $Summary
    }

    if ($Operation -ieq "Update policy" -and $PolicyId -and $IdentityLookup.ContainsKey($PolicyId)) {
        return "Updated conditional access policy '$([string]$IdentityLookup[$PolicyId])'. User changes were not included in this audit record."
    }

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
            return "$Summary $($Changes -join ' ')"
        }
        return "$Summary."
    }

    return $Changes -join " "
}

function ConvertTo-AuditValueString {
    param([object]$Value)

    if ($null -eq $Value) { return "" }
    if ($Value -is [string]) { return $Value.Trim() }
    if ($Value -is [System.ValueType]) { return ([string]$Value).Trim() }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [System.Collections.IDictionary]) {
        $Items = @($Value)
        if ($Items.Count -eq 0) { return "" }
        return ($Items | ForEach-Object { ConvertTo-AuditValueString -Value $_ }) -join ", "
    }
    return (ConvertTo-Json -InputObject $Value -Compress -Depth 10).Trim()
}

function Get-AuditIdentityIds {
    param([object[]]$Records)

    $IdentityPropertyPattern = '(?i)(user|group|member|owner|identity|principal|assignee|delegate|role|objectid|directoryobject|target)'
    $GuidPattern = '\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b'
    $IdentityIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($Record in $Records) {
        $Data = $Record.auditData
        foreach ($Property in @($Data.ModifiedProperties) + @($Data.Parameters) + @($Data.PropertyCollection)) {
            if ([string]$Property.Name -ieq "PolicyDetail") {
                foreach ($Value in @($Property.OldValue, $Property.NewValue)) {
                    $UserSets = Get-AuditConditionalAccessUserSets -PolicyDetail $Value
                    foreach ($Scope in @("Include", "Exclude")) {
                        foreach ($UserId in $UserSets[$Scope]) {
                            [void]$IdentityIds.Add($UserId)
                        }
                    }
                }
                continue
            }

            if ([string]$Property.Name -notmatch $IdentityPropertyPattern) { continue }
            foreach ($Value in @($Property.OldValue, $Property.NewValue, $Property.Value)) {
                $ValueText = ConvertTo-AuditValueString -Value $Value
                foreach ($Match in [regex]::Matches($ValueText, $GuidPattern)) {
                    [void]$IdentityIds.Add($Match.Value)
                }
            }
        }
    }

    return @($IdentityIds)
}

function ConvertTo-HtmlEncoded {
    param([AllowEmptyString()][string]$Value)
    return [System.Net.WebUtility]::HtmlEncode($Value)
}

function ConvertTo-AuditDashboardTable {
    param(
        [object[]]$Records,
        [string]$PropertyName,
        [string]$Title
    )

    $Groups = @(
        $Records |
            ForEach-Object {
                $Value = [string]$_.PSObject.Properties[$PropertyName].Value
                if ([string]::IsNullOrWhiteSpace($Value)) { $Value = "(not recorded)" }
                [PSCustomObject]@{ Value = $Value }
            } |
            Group-Object -Property Value |
            Sort-Object @{ Expression = { $_.Count }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $false }
    )

    $TotalRecords = $Records.Count
    $VisibleGroups = @($Groups | Select-Object -First 10)
    $Html = @(
        "<h3>$(ConvertTo-HtmlEncoded -Value $Title)</h3>"
        "<table border='1' cellpadding='6' cellspacing='0'><thead><tr><th>$(ConvertTo-HtmlEncoded -Value $Title)</th><th>Records</th><th>Share</th></tr></thead><tbody>"
        if ($VisibleGroups.Count -eq 0) {
            "<tr><td colspan='3'>No records</td></tr>"
        }
        foreach ($Group in $VisibleGroups) {
            $Share = if ($TotalRecords -gt 0) { "{0:P1}" -f ($Group.Count / $TotalRecords) } else { "0.0%" }
            "<tr><td>$(ConvertTo-HtmlEncoded -Value $Group.Name)</td><td>$($Group.Count)</td><td>$Share</td></tr>"
        }
        if ($Groups.Count -gt $VisibleGroups.Count) {
            "<tr><td colspan='3'>Showing the top 10 of $($Groups.Count) values.</td></tr>"
        }
        "</tbody></table>"
    )
    return $Html -join "`n"
}

function Get-AuditRecordType {
    param(
        [object]$Record,
        [object]$AuditData
    )

    foreach ($Candidate in @($Record.auditLogRecordType, $Record.recordType, $AuditData.auditLogRecordType, $AuditData.RecordType)) {
        $Value = [string]$Candidate
        if (-not [string]::IsNullOrWhiteSpace($Value)) { return $Value }
    }

    return ""
}

function Get-AuditWorkload {
    param(
        [object]$Record,
        [object]$AuditData
    )

    foreach ($Candidate in @($Record.service, $AuditData.Workload, $AuditData.Service)) {
        $Value = [string]$Candidate
        if (-not [string]::IsNullOrWhiteSpace($Value)) { return $Value }
    }

    $RecordType = Get-AuditRecordType -Record $Record -AuditData $AuditData
    switch -Regex ($RecordType) {
        '^Exchange' { return "Exchange" }
        '^SharePoint' { return "SharePoint" }
        '^OneDrive' { return "OneDrive" }
        '^(AzureActiveDirectory|Entra)' { return "Entra ID" }
        '^(MicrosoftTeams|Teams)' { return "Teams" }
        '^(SecurityComplianceCenter|Compliance|Dlp)' { return "Purview" }
        '^(PowerApps|PowerPlatform)' { return "Power Platform" }
    }

    if (-not [string]::IsNullOrWhiteSpace($RecordType)) {
        return "Other ($RecordType)"
    }
    return "Unknown"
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

    $HumanRecords = @($RawRecords |
        Sort-Object id -Unique |
        Where-Object {
            $_.userType -notin @("system", "application", "servicePrincipal", "systemPolicy") -and
            $_.userPrincipalName -and
            $_.userPrincipalName -notmatch $SystemAccountPattern -and
            $_.userPrincipalName -match '@'
        })

    $IdentityCachePath = Join-Path $OutputDir "AuditIdentityCache.json"
    $IdentityLookup = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $IdentityCacheEntries = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    $IdentityLookupFailures = 0
    $IdentityCacheMaxAge = [TimeSpan]::FromDays(30)
    if (Test-Path -LiteralPath $IdentityCachePath -PathType Leaf) {
        try {
            $CachedEntries = @(Get-Content -LiteralPath $IdentityCachePath -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop)
            foreach ($CachedEntry in $CachedEntries) {
                $CachedId = [string]$CachedEntry.id
                $CachedDisplayName = [string]$CachedEntry.displayName
                $CachedResolvedAt = [datetimeoffset]::MinValue
                if ([string]::IsNullOrWhiteSpace($CachedId) -or
                    [string]::IsNullOrWhiteSpace($CachedDisplayName) -or
                    -not [datetimeoffset]::TryParse([string]$CachedEntry.resolvedAtUtc, [ref]$CachedResolvedAt) -or
                    $CachedResolvedAt -lt ([datetimeoffset]::UtcNow - $IdentityCacheMaxAge)) {
                    continue
                }

                $IdentityLookup[$CachedId] = $CachedDisplayName
                $IdentityCacheEntries[$CachedId] = [PSCustomObject]@{
                    id            = $CachedId
                    displayName   = $CachedDisplayName
                    resolvedAtUtc = $CachedResolvedAt.ToUniversalTime().ToString("o")
                }
            }
            Write-AuditLog -Message "Loaded $($IdentityLookup.Count) recent directory identity responses from the local cache."
        }
        catch {
            $IdentityLookup.Clear()
            $IdentityCacheEntries.Clear()
            Write-AuditLog -Message "Could not read the directory identity cache '$IdentityCachePath': $($_.Exception.Message). Identities will be looked up through Microsoft Graph." -Level "Warning"
        }
    }

    $IdentityIds = @(Get-AuditIdentityIds -Records $HumanRecords)
    $UncachedIdentityIds = @($IdentityIds | Where-Object { -not $IdentityLookup.ContainsKey($_) })
    for ($Offset = 0; $Offset -lt $UncachedIdentityIds.Count; $Offset += 100) {
        $Batch = @($UncachedIdentityIds | Select-Object -Skip $Offset -First 100 |
            Where-Object { -not $IdentityLookup.ContainsKey($_) })
        if ($Batch.Count -eq 0) { continue }

        try {
            $LookupResponse = Invoke-MgGraphRequest -Method POST `
                -Uri "https://graph.microsoft.com/v1.0/directoryObjects/getByIds" `
                -Body @{ ids = $Batch; types = @("user", "group", "device", "orgContact", "servicePrincipal") } `
                -ErrorAction Stop
            foreach ($DirectoryObject in $LookupResponse.value) {
                $DisplayName = [string]$DirectoryObject.displayName
                if ($DirectoryObject.userPrincipalName) {
                    if ([string]::IsNullOrWhiteSpace($DisplayName)) {
                        $DisplayName = [string]$DirectoryObject.userPrincipalName
                    }
                    else {
                        $DisplayName = "$DisplayName ($($DirectoryObject.userPrincipalName))"
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($DisplayName) -and $DirectoryObject.id) {
                    $DirectoryObjectId = [string]$DirectoryObject.id
                    $IdentityLookup[$DirectoryObjectId] = $DisplayName
                    $IdentityCacheEntries[$DirectoryObjectId] = [PSCustomObject]@{
                        id            = $DirectoryObjectId
                        displayName   = $DisplayName
                        resolvedAtUtc = [datetimeoffset]::UtcNow.ToString("o")
                    }
                }
            }
        }
        catch {
            $IdentityLookupFailures++
            Write-AuditLog -Message "Could not resolve a batch of audit identity values through Microsoft Graph: $($_.Exception.Message). GUIDs in Notes will remain unresolved." -Level "Warning"
        }
    }

    $ConditionalAccessPolicyIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($Record in $HumanRecords) {
        if ([string]$Record.operation -ine "Update policy") { continue }
        if ([string]$Record.auditData.ObjectId -notmatch '^Policy_([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})$') {
            continue
        }
        $PolicyId = $Matches[1]
        [void]$ConditionalAccessPolicyIds.Add($PolicyId)
    }

    $PolicyLookupFailures = 0
    foreach ($PolicyId in $ConditionalAccessPolicyIds) {
        if ($IdentityLookup.ContainsKey($PolicyId)) { continue }

        try {
            $PolicyResponse = Invoke-MgGraphRequest -Method GET `
                -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/$PolicyId" `
                -ErrorAction Stop
            $PolicyName = [string]$PolicyResponse.displayName
            if ([string]::IsNullOrWhiteSpace($PolicyName)) {
                $PolicyLookupFailures++
                Write-AuditLog -Message "Conditional Access policy '$PolicyId' did not return a display name; its Notes entry will retain the policy ID." -Level "Warning"
                continue
            }

            $IdentityLookup[$PolicyId] = $PolicyName
            $IdentityCacheEntries[$PolicyId] = [PSCustomObject]@{
                id            = $PolicyId
                displayName   = $PolicyName
                resolvedAtUtc = [datetimeoffset]::UtcNow.ToString("o")
            }
        }
        catch {
            $PolicyLookupFailures++
            Write-AuditLog -Message "Could not resolve Conditional Access policy '$PolicyId' through Microsoft Graph: $($_.Exception.Message). Its Notes entry will retain the policy ID." -Level "Warning"
        }
    }

    if ($IdentityCacheEntries.Count -gt 0) {
        try {
            ConvertTo-Json -InputObject @($IdentityCacheEntries.Values) -Depth 3 |
                Set-Content -LiteralPath $IdentityCachePath -Encoding utf8 -ErrorAction Stop
            Write-AuditLog -Message "Saved $($IdentityCacheEntries.Count) directory identity responses to the local cache."
        }
        catch {
            Write-AuditLog -Message "Could not save the directory identity cache '$IdentityCachePath': $($_.Exception.Message)." -Level "Warning"
        }
    }

    if ($IdentityIds.Count -gt 0) {
        Write-AuditLog -Message "Resolved $($IdentityLookup.Count) of $($IdentityIds.Count) distinct identity references from audit records."
    }

    $ParsedReport = @($HumanRecords |
        ForEach-Object {
            $Record = $_
            $Data = $Record.auditData
            $Details = ""
            $Notes = ""

            if ($Data.Parameters) {
                $Details = ($Data.Parameters | ForEach-Object { "$($_.Name): $($_.Value)" }) -join " | "
                $Notes = ConvertTo-AuditNotes -Operation $Record.operation -ModifiedProperties @($Data.Parameters) -IdentityLookup $IdentityLookup -TargetObject $Data.ObjectId
            }
            elseif ($Data.ModifiedProperties) {
                $Details = ($Data.ModifiedProperties | ForEach-Object {
                    "$($_.Name): [$($_.OldValue)] -> [$($_.NewValue)]"
                }) -join " | "
                $Notes = ConvertTo-AuditNotes -Operation $Record.operation -ModifiedProperties @($Data.ModifiedProperties) -IdentityLookup $IdentityLookup -TargetObject $Data.ObjectId
            }
            elseif ($Data.PropertyCollection) {
                $SelectedProperties = @($Data.PropertyCollection | Where-Object {
                    $_.Name -match "operation_name|resource\.id|activity\.name|environment"
                })
                $Details = ($SelectedProperties | ForEach-Object { "$($_.Name): $($_.Value)" }) -join " | "
                $Notes = ConvertTo-AuditNotes -Operation $Record.operation -ModifiedProperties $SelectedProperties -IdentityLookup $IdentityLookup -TargetObject $Data.ObjectId
            }
            elseif ($Data.NewValue -or $Data.OldValue) {
                $Details = "OldValue: [$($Data.OldValue)] -> NewValue: [$($Data.NewValue)]"
                $Notes = ConvertTo-AuditNotes -Operation $Record.operation -ModifiedProperties @(
                    [PSCustomObject]@{ Name = "Setting"; OldValue = $Data.OldValue; NewValue = $Data.NewValue }
                ) -IdentityLookup $IdentityLookup -TargetObject $Data.ObjectId
            }
            elseif ($Data.CmdletName) {
                $Details = "Cmdlet: $($Data.CmdletName) | Args: $($Data.CmdletParameters | ConvertTo-Json -Compress)"
                $ParameterNotes = ConvertTo-AuditNotes -Operation $Record.operation -ModifiedProperties @($Data.CmdletParameters) -IdentityLookup $IdentityLookup -TargetObject $Data.ObjectId
                $Notes = "Ran $($Data.CmdletName). $ParameterNotes".Trim()
            }

            if ([string]::IsNullOrWhiteSpace($Notes)) {
                $OperationText = [string]$Record.operation
                $Notes = if ([string]::IsNullOrWhiteSpace($OperationText)) { "Audit record captured." } else { "Performed $OperationText." }
                if (-not [string]::IsNullOrWhiteSpace([string]$Data.ObjectId)) { $Notes += " Target: $($Data.ObjectId)." }
                if (-not [string]::IsNullOrWhiteSpace([string]$Data.ResultStatus)) { $Notes += " Result: $($Data.ResultStatus)." }
                $Notes += " Detailed setting changes were not included in the audit record."
            }

            $AuditRecordType = Get-AuditRecordType -Record $Record -AuditData $Data
            [PSCustomObject]@{
                TimestampUTC     = ([datetime]$Record.createdDateTime).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
                Workload         = Get-AuditWorkload -Record $Record -AuditData $Data
                AuditRecordType  = $AuditRecordType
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
    $ReportDate = $RunTimestamp # Reuse shared timestamp
    $ExportPath = Join-Path $OutputDir "Graph_HumanAdmin_TenantConfig_Audit_$ReportDate.csv"
    if ($ParsedReport.Count -gt 0) {
        $ParsedReport | Sort-Object TimestampUTC -Descending | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
    }
    else {
        '"TimestampUTC","Workload","AuditRecordType","AdminUser","UserType","ClientIP","Operation","TargetObject","ModifiedSettings","ResultStatus","Notes"' |
            Set-Content -Path $ExportPath -Encoding utf8
    }

    Write-AuditLog -Message "Exported $($ParsedReport.Count) human admin configuration changes to $ExportPath."

    $UniqueAdminCount = @($ParsedReport | ForEach-Object { $_.AdminUser } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique).Count
    $UniqueWorkloadCount = @($ParsedReport | ForEach-Object { $_.Workload } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique).Count
    $UniqueOperationCount = @($ParsedReport | ForEach-Object { $_.Operation } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique).Count
    $UniqueClientIpCount = @($ParsedReport | ForEach-Object { $_.ClientIP } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique).Count

    # Build HTML email body cleanly as an array of strings
    $HtmlBody = @(
        "<p>The scheduled 180-day Microsoft 365 tenant configuration audit has completed on <strong>$(ConvertTo-HtmlEncoded -Value $env:COMPUTERNAME)</strong>.</p>"
        "<ul>"
        "  <li><strong>Period Covered (UTC):</strong> $(ConvertTo-HtmlEncoded -Value $Start.ToString('yyyy-MM-dd')) to $(ConvertTo-HtmlEncoded -Value $End.ToString('yyyy-MM-dd'))</li>"
        "  <li><strong>Human Admin Changes Detected:</strong> $($ParsedReport.Count)</li>"
        "  <li><strong>Local Archive Path:</strong> $(ConvertTo-HtmlEncoded -Value $ExportPath)</li>"
        "</ul>"
        "<h2>Activity analysis</h2>"
        "<p><strong>Reported changes:</strong> $($ParsedReport.Count) &nbsp; <strong>Administrators:</strong> $UniqueAdminCount &nbsp; <strong>Workloads:</strong> $UniqueWorkloadCount &nbsp; <strong>Operations:</strong> $UniqueOperationCount &nbsp; <strong>Client IPs:</strong> $UniqueClientIpCount</p>"
        "<p>Top categories are ranked by record count; share is the percentage of all reported changes.</p>"
        (ConvertTo-AuditDashboardTable -Records $ParsedReport -PropertyName "AdminUser" -Title "Admin user")
        (ConvertTo-AuditDashboardTable -Records $ParsedReport -PropertyName "Workload" -Title "Workload")
        (ConvertTo-AuditDashboardTable -Records $ParsedReport -PropertyName "Operation" -Title "Operation")
        (ConvertTo-AuditDashboardTable -Records $ParsedReport -PropertyName "ResultStatus" -Title "Result status")
        (ConvertTo-AuditDashboardTable -Records $ParsedReport -PropertyName "ClientIP" -Title "Client IP")
        "<p>Please review the attached CSV file against your change management log to verify that all modifications were authorized.</p>"
    ) -join "`n"
    if ($IdentityLookupFailures -gt 0 -or $PolicyLookupFailures -gt 0) {
        $HtmlBody += "<p><strong>Identity lookup warning:</strong> Some identity or Conditional Access policy names could not be resolved. Unresolved values remain as GUIDs in Notes; see the audit log for details.</p>"
    }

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
