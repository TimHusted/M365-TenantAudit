<#
.SYNOPSIS
    Part 1: Provisions the Exchange Online shared mailbox and restricts Graph Mail.Send access.
.VERSION
    2.1.0
.DESCRIPTION
    Creates a dedicated shared mailbox for sending M365 tenant audit reports, hides it from
    the Global Address List, creates a mail-enabled security group, and applies an Exchange
    Online Application Access Policy so the Entra ID App Registration can ONLY send email
    from this single mailbox.
.NOTES
    Run on: Admin Workstation (in PowerShell 7 / pwsh.exe)
    Required Role: Exchange Administrator
#>

#Requires -Version 7.0
$ErrorActionPreference = "Stop"
$ScriptVersion = "2.1.0"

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

$MailboxName       = [string]$Config.Exchange.MailboxName
$MailboxAlias      = [string]$Config.Exchange.MailboxAlias
$SenderAddress     = [string]$Config.Mail.SenderAddress
$AppClientId       = [string]$Config.Tenant.ClientId
$SecurityGroup     = [string]$Config.Exchange.SecurityGroupName
$SecurityGroupSmtp = [string]$Config.Exchange.SecurityGroupSmtp

$RequiredConfigValues = @{
    "Exchange.MailboxName"       = $MailboxName
    "Exchange.MailboxAlias"      = $MailboxAlias
    "Mail.SenderAddress"         = $SenderAddress
    "Tenant.ClientId"            = $AppClientId
    "Exchange.SecurityGroupName" = $SecurityGroup
    "Exchange.SecurityGroupSmtp" = $SecurityGroupSmtp
}
$MissingConfigValues = @($RequiredConfigValues.GetEnumerator() | Where-Object { [string]::IsNullOrWhiteSpace($_.Value) })
if ($MissingConfigValues.Count -gt 0) {
    throw "Missing required configuration values: $($MissingConfigValues.Key -join ', ')."
}

$ParsedClientId = [guid]::Empty
if (-not [guid]::TryParse($AppClientId, [ref]$ParsedClientId)) {
    throw "Tenant.ClientId must be a valid GUID."
}

# ==============================================================================
# 2. CONNECT TO EXCHANGE ONLINE
# ==============================================================================
if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    Write-Host "Installing ExchangeOnlineManagement module..." -ForegroundColor Cyan
    Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber
}

Write-Host "Connecting to Exchange Online..." -ForegroundColor Cyan
Connect-ExchangeOnline -ShowBanner:$false
$ExchangeConnection = Get-ConnectionInformation |
    Where-Object { $_.State -eq "Connected" } |
    Select-Object -First 1

if (-not $ExchangeConnection) {
    throw "Exchange Online sign-in did not establish a connected session. The mailbox setup has not started."
}

Write-Host "Exchange Online connection established." -ForegroundColor Green

try {
    function Assert-AuditMailbox {
        param(
            [Parameter(Mandatory = $true)]
            [object]$Mailbox
        )

        if ($Mailbox.RecipientTypeDetails -ne "SharedMailbox") {
            throw "Address '$SenderAddress' resolves to '$($Mailbox.RecipientTypeDetails)', not a shared mailbox."
        }

        if ($Mailbox.Alias -ne $MailboxAlias) {
            throw "Address '$SenderAddress' belongs to mailbox alias '$($Mailbox.Alias)', not the configured target alias '$MailboxAlias'."
        }

        $MailboxAddresses = @(
            $Mailbox.EmailAddresses | ForEach-Object {
                $AddressValue = $_.ToString()
                if ($AddressValue -match '^[^:]+:(.*)$') {
                    $Matches[1]
                }
                else {
                    $AddressValue
                }
            }
        )

        if ($MailboxAddresses -notcontains $SenderAddress) {
            throw "Configured sender address '$SenderAddress' is not bound to the target shared mailbox '$MailboxAlias'."
        }

        if ($Mailbox.PrimarySmtpAddress.ToString() -ine $SenderAddress) {
            throw "Configured sender address '$SenderAddress' is a proxy address on the target mailbox, but is not its primary SMTP address '$($Mailbox.PrimarySmtpAddress)'. Use the primary SMTP address for Graph sending."
        }
    }

    # ==========================================================================
    # 3. CREATE SHARED MAILBOX & HIDE FROM ADDRESS LISTS
    # ==========================================================================
    $ExistingRecipient = @(Get-Recipient -Identity $SenderAddress -ErrorAction SilentlyContinue)
    if ($ExistingRecipient.Count -gt 1) {
        throw "Sender address '$SenderAddress' resolves to multiple Exchange recipients; refusing to create or modify a mailbox."
    }

    if ($ExistingRecipient.Count -eq 1) {
        if ($ExistingRecipient[0].RecipientTypeDetails -ne "SharedMailbox") {
            throw "Sender address '$SenderAddress' is already assigned to recipient '$($ExistingRecipient[0].Name)' of type '$($ExistingRecipient[0].RecipientTypeDetails)'. Refusing to modify or create a mailbox."
        }

        $Mailbox = Get-Mailbox -Identity $ExistingRecipient[0].Identity -ErrorAction Stop
        Assert-AuditMailbox -Mailbox $Mailbox
        Write-Host "Shared mailbox $SenderAddress already exists; verified its primary SMTP address and target mailbox identity." -ForegroundColor Yellow
    }
    else {
        $MailboxByAlias = Get-Mailbox -Identity $MailboxAlias -ErrorAction SilentlyContinue
        if ($MailboxByAlias) {
            throw "Target mailbox alias '$MailboxAlias' already exists, but sender address '$SenderAddress' does not resolve to it. Refusing to create a duplicate mailbox."
        }

        New-Mailbox -Shared -Name $MailboxName -DisplayName $MailboxName -Alias $MailboxAlias -PrimarySmtpAddress $SenderAddress | Out-Null
        $Mailbox = Get-Mailbox -Identity $SenderAddress -ErrorAction Stop
        Assert-AuditMailbox -Mailbox $Mailbox
        Write-Host "Created shared mailbox: $SenderAddress" -ForegroundColor Green
    }

    Set-Mailbox -Identity $SenderAddress -HiddenFromAddressListsEnabled $true
    Write-Host "Hidden $SenderAddress from Global Address List." -ForegroundColor Green

    # ==========================================================================
    # 4. CREATE MAIL-ENABLED SECURITY GROUP FOR ACCESS SCOPING
    # ==========================================================================
    if (-not (Get-DistributionGroup -Identity $SecurityGroup -ErrorAction SilentlyContinue)) {
        New-DistributionGroup -Name $SecurityGroup -Type "Security" -PrimarySmtpAddress $SecurityGroupSmtp | Out-Null
        Write-Host "Created mail-enabled security group: $SecurityGroup" -ForegroundColor Green
        Start-Sleep -Seconds 10 # Allow brief directory replication
    }
    else {
        Write-Host "Security group $SecurityGroup already exists." -ForegroundColor Yellow
    }

    $Members = Get-DistributionGroupMember -Identity $SecurityGroup -ErrorAction SilentlyContinue
    if ($Members.PrimarySmtpAddress -notcontains $SenderAddress) {
        Add-DistributionGroupMember -Identity $SecurityGroup -Member $SenderAddress
        Write-Host "Added $SenderAddress to $SecurityGroup." -ForegroundColor Green
    }

    # ==========================================================================
    # 5. APPLY APPLICATION ACCESS POLICY TO LOCK DOWN MAIL.SEND
    # ==========================================================================
    $ExistingPolicy = Get-ApplicationAccessPolicy -ErrorAction SilentlyContinue |
        Where-Object { $_.AppId -eq $AppClientId }
    $SenderPolicyCheck = Test-ApplicationAccessPolicy -Identity $SenderAddress -AppId $AppClientId `
        -ErrorAction SilentlyContinue

    if (-not $ExistingPolicy) {
        New-ApplicationAccessPolicy `
            -AppId $AppClientId `
            -PolicyScopeGroupId $SecurityGroup `
            -AccessRight RestrictAccess `
            -Description "Restricts M365 Tenant Config Audit app to send email solely from $SenderAddress" | Out-Null
        Write-Host "Applied ApplicationAccessPolicy restricting AppId $AppClientId to $SecurityGroup." -ForegroundColor Green
    }
    elseif ($SenderPolicyCheck.AccessCheckResult -ne "Granted") {
        Write-Host "A policy already exists for AppId $AppClientId, but the sender is not currently Granted. Review the policy scope and any DenyAccess policies." -ForegroundColor Red
    }
    else {
        Write-Host "ApplicationAccessPolicy already exists for AppId $AppClientId." -ForegroundColor Yellow
    }

    # ==========================================================================
    # 6. TEST & VERIFY POLICY ACCESS
    # ==========================================================================
    Write-Host "`nTesting Application Access Policy (Note: Policy changes can take up to 30 mins to propagate):" -ForegroundColor Cyan
    Test-ApplicationAccessPolicy -Identity $SenderAddress -AppId $AppClientId | Format-List Identity, AppId, AccessCheckResult
}
finally {
    Disconnect-ExchangeOnline -Confirm:$false
}
