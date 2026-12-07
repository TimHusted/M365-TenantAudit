<#
.SYNOPSIS
    Part 2: Configures the Application Server PowerShell 7 (pwsh) environment, certificate, and Scheduled Task.
.VERSION
    2.2.3
.DESCRIPTION
    1. Installs Microsoft.Graph modules under -Scope AllUsers so scheduled-task accounts can access them.
    2. Creates the audit working directory configured by Audit.OutputDirectory.
    3. Generates a 2-year self-signed certificate in Cert:\LocalMachine\My and exports the .cer public key.
    4. Registers the scheduled task as a dedicated local user by default, with optional gMSA or explicitly enabled SYSTEM mode.
.NOTES
    Run on: Application Server (MUST be run as Administrator inside pwsh.exe)
    Do not run this setup on a domain controller.
#>

#Requires -Version 7.0
#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$ScriptVersion = "2.2.3"

$OperatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
if ($OperatingSystem.ProductType -eq 2) {
    throw "This setup must run on a dedicated application server, not a domain controller."
}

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

$AuditDir              = [string]$Config.Audit.OutputDirectory
$CertSubject           = [string]$Config.AppServer.CertificateSubject
$CertValidYears        = [int]$Config.AppServer.CertificateValidityYears
$RegisterTask          = $Config.AppServer.RegisterTask
$ReplaceExistingTask   = $Config.AppServer.ReplaceExistingTask
$TaskAccountType       = [string]$Config.AppServer.TaskAccountType
$TaskLocalAccountName = [string]$Config.AppServer.TaskLocalAccountName
$TaskServiceAccount    = [string]$Config.AppServer.TaskServiceAccount
$AllowLocalSystem      = $Config.AppServer.AllowLocalSystem
$TaskName              = [string]$Config.AppServer.TaskName
$MainScriptPath        = Join-Path $AuditDir "Run-TenantConfigAudit.ps1"
$ExistingTask          = $null
$ConfigureTaskIdentity = -not $RegisterTask

$RequiredConfigValues = @{
    "Audit.OutputDirectory"            = $AuditDir
    "AppServer.CertificateSubject"     = $CertSubject
    "AppServer.TaskAccountType"        = $TaskAccountType
    "AppServer.TaskName"               = $TaskName
}
$MissingConfigValues = @($RequiredConfigValues.GetEnumerator() | Where-Object { [string]::IsNullOrWhiteSpace($_.Value) })
if ($MissingConfigValues.Count -gt 0) {
    throw "Missing required configuration values: $($MissingConfigValues.Key -join ', ')."
}
if ($CertValidYears -lt 1 -or $CertValidYears -gt 10) {
    throw "AppServer.CertificateValidityYears must be between 1 and 10."
}
if ($RegisterTask -isnot [bool] -or $ReplaceExistingTask -isnot [bool] -or $AllowLocalSystem -isnot [bool]) {
    throw "AppServer.RegisterTask, AppServer.ReplaceExistingTask, and AppServer.AllowLocalSystem must be Boolean values in the PSD1 configuration."
}

if ($RegisterTask) {
    $ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $ConfigureTaskIdentity = -not $ExistingTask -or $ReplaceExistingTask
}

if ($TaskAccountType -notin @("LocalUser", "gMSA", "SYSTEM")) {
    throw "TaskAccountType must be 'LocalUser', 'gMSA', or 'SYSTEM'."
}

$TaskAccountSid = $null
$TaskPrincipalUserId = $null
$TaskCredential = $null
if ($TaskAccountType -eq "SYSTEM") {
    if (-not $AllowLocalSystem) {
        throw "LocalSystem is disabled by default. After reviewing its full local-host privileges and blast radius, explicitly set AppServer.AllowLocalSystem = `$true to use it."
    }

    Write-Warning "LocalSystem has extensive control of this server. Use it only as a last resort on a dedicated, hardened application server; protect the script, configuration, certificate, and audit directory from untrusted modification."
}
elseif (-not $ConfigureTaskIdentity) {
    Write-Warning "The existing task will not be replaced, so no $TaskAccountType account or permissions were configured. Set `$ReplaceExistingTask = `$true to apply the selected task identity."
}
elseif ($TaskAccountType -eq "gMSA") {
    if ($TaskServiceAccount -notmatch '^[^\\]+\\[^\\]+\$$') {
        throw "TaskServiceAccount must use DOMAIN\AccountName$ format for a gMSA."
    }

    $TestGmsaCommand = Get-Command Test-ADServiceAccount -ErrorAction SilentlyContinue
    if (-not $TestGmsaCommand) {
        throw "gMSA mode requires the ActiveDirectory PowerShell module and a locally installed gMSA. Install the account and verify it with Test-ADServiceAccount before rerunning setup."
    }

    $GmsaSamAccountName = ($TaskServiceAccount -split '\\')[-1].TrimEnd('$')
    if (-not (Test-ADServiceAccount -Identity $GmsaSamAccountName)) {
        throw "The app server cannot use gMSA '$TaskServiceAccount'. Confirm the computer is permitted to retrieve the managed password, then install and test the gMSA locally."
    }

    try {
        $TaskAccountSid = ([System.Security.Principal.NTAccount]::new($TaskServiceAccount)).Translate(
            [System.Security.Principal.SecurityIdentifier]
        ).Value
        $TaskPrincipalUserId = $TaskServiceAccount
    }
    catch {
        throw "Could not resolve gMSA '$TaskServiceAccount' to a security identifier: $($_.Exception.Message)"
    }
}
elseif ($TaskAccountType -eq "LocalUser") {
    if ($TaskLocalAccountName -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$') {
        throw "TaskLocalAccountName must be a simple local account name of 1-20 letters, numbers, periods, underscores, or hyphens."
    }

    $TaskPrincipalUserId = "$env:COMPUTERNAME\$TaskLocalAccountName"
    $LocalTaskAccount = Get-LocalUser -Name $TaskLocalAccountName -ErrorAction SilentlyContinue
    if (-not $LocalTaskAccount) {
        $TaskCredential = Get-Credential -UserName $TaskPrincipalUserId -Message "Create the dedicated standard local task account. Store its password in your approved vault; it will not be saved in the configuration file."
        if (-not $TaskCredential) {
            throw "A password is required to create local task account '$TaskPrincipalUserId'."
        }
        if ($TaskCredential.UserName -ine $TaskPrincipalUserId) {
            throw "Enter credentials for '$TaskPrincipalUserId' when creating the local task account."
        }
        if ($TaskCredential.Password.Length -eq 0) {
            throw "The local task account password cannot be empty."
        }

        New-LocalUser -Name $TaskLocalAccountName -Password $TaskCredential.Password -Description "Runs the 365 tenant configuration audit task." | Out-Null
        $LocalTaskAccount = Get-LocalUser -Name $TaskLocalAccountName -ErrorAction Stop
        Write-Host "Created standard local user '$TaskPrincipalUserId'." -ForegroundColor Green
    }

    $UsersGroup = Get-LocalGroup -SID "S-1-5-32-545" -ErrorAction Stop
    $IsUsersGroupMember = @(Get-LocalGroupMember -Group $UsersGroup.Name -ErrorAction Stop |
        Where-Object { $_.SID.Value -eq $LocalTaskAccount.SID.Value }).Count -gt 0
    if (-not $IsUsersGroupMember) {
        Add-LocalGroupMember -Group $UsersGroup.Name -Member $TaskPrincipalUserId -ErrorAction Stop
    }

    if (-not $LocalTaskAccount.Enabled) {
        throw "Local task account '$TaskPrincipalUserId' is disabled. Enable it or choose another account before continuing."
    }
    $TaskAccountSid = $LocalTaskAccount.SID.Value
}

if ($TaskAccountSid -and $TaskAccountType -ne "SYSTEM") {
    $AdministratorsGroup = Get-LocalGroup -SID "S-1-5-32-544" -ErrorAction Stop
    $IsLocalAdministrator = @(Get-LocalGroupMember -Group $AdministratorsGroup.Name -ErrorAction Stop |
        Where-Object { $_.SID.Value -eq $TaskAccountSid }).Count -gt 0
    if ($IsLocalAdministrator) {
        throw "Task identity '$TaskPrincipalUserId' is a direct member of the local Administrators group. Remove that membership and use a standard account with only the required task, certificate-key, and audit-directory access."
    }
}

# ==============================================================================
# 2. CONFIGURE TLS 1.2+ & INSTALL GRAPH MODULES FOR ALL USERS
# ==============================================================================
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$RequiredModules = @(
    "Microsoft.Graph.Authentication",
    "Microsoft.Graph.Users.Actions"
)

$AllUsersModulePath = Join-Path $env:ProgramFiles "PowerShell\Modules"
$AllUsersModulePrefix = $AllUsersModulePath.TrimEnd('\') + '\'
$ModulesToInstall = @()

foreach ($Mod in $RequiredModules) {
    $InstalledModule = Get-Module -ListAvailable -Name $Mod |
        Where-Object {
            $_.ModuleBase.StartsWith($AllUsersModulePrefix, [System.StringComparison]::OrdinalIgnoreCase)
        } |
        Sort-Object Version -Descending |
        Select-Object -First 1

    if ($InstalledModule) {
        Write-Host "Using existing AllUsers module $Mod $($InstalledModule.Version)." -ForegroundColor Green
    }
    else {
        $ModulesToInstall += $Mod
    }
}

if ($ModulesToInstall.Count -gt 0) {
    $GalleryPolicy = (Get-PSRepository -Name "PSGallery" -ErrorAction Stop).InstallationPolicy

    try {
        if ($GalleryPolicy -ne "Trusted") {
            Set-PSRepository -Name "PSGallery" -InstallationPolicy Trusted
        }

        foreach ($Mod in $ModulesToInstall) {
            Write-Host "Installing $Mod for AllUsers ($AllUsersModulePath)..." -ForegroundColor Cyan
            Install-Module -Name $Mod -Scope AllUsers -Force -AllowClobber
        }
    }
    finally {
        if ($GalleryPolicy -ne "Trusted") {
            Set-PSRepository -Name "PSGallery" -InstallationPolicy $GalleryPolicy
        }
    }
}

Write-Host "`nVerifying installed modules:" -ForegroundColor Green
Get-Module -ListAvailable -Name $RequiredModules | Select-Object Name, Version, Path | Format-Table -AutoSize

# ==============================================================================
# 3. CREATE WORKING DIRECTORY
# ==============================================================================
if (-not (Test-Path $AuditDir)) {
    New-Item -ItemType Directory -Path $AuditDir -Force | Out-Null
    Write-Host "Created working directory: $AuditDir" -ForegroundColor Green
}

# ==============================================================================
# 4. GENERATE SELF-SIGNED CERTIFICATE & EXPORT PUBLIC KEY (.CER)
# ==============================================================================
$ValidCertificates = @(Get-ChildItem "Cert:\LocalMachine\My" |
    Where-Object {
        $_.Subject -eq $CertSubject -and
        $_.HasPrivateKey -and
        $_.NotAfter -gt (Get-Date).AddDays(30) -and
        $_.Thumbprint
    })

if ($ValidCertificates.Count -gt 1) {
    $Thumbprints = $ValidCertificates.Thumbprint -join ", "
    throw "Multiple valid certificates match '$CertSubject' ($Thumbprints). Remove ambiguity only after verifying which certificate is registered in Entra ID and configured in the audit script."
}

$NewCertificateCreated = $false
if ($ValidCertificates.Count -eq 1) {
    $Cert = $ValidCertificates[0]
}
else {
    $Cert = $null
}
if (-not $Cert) {
    $CertParams = @{
        Subject           = $CertSubject
        CertStoreLocation = "Cert:\LocalMachine\My"
        KeyExportPolicy   = "Exportable"
        KeySpec           = "Signature"
        KeyLength         = 2048
        KeyAlgorithm      = "RSA"
        HashAlgorithm     = "SHA256"
        NotAfter          = (Get-Date).AddYears($CertValidYears)
    }
    $Cert = New-SelfSignedCertificate @CertParams
    $NewCertificateCreated = $true
}
$CerPath = Join-Path $AuditDir "M365-TenantConfig-Audit.cer"
Export-Certificate -Cert $Cert -FilePath $CerPath -Force | Out-Null

if ($TaskAccountType -ne "SYSTEM" -and $ConfigureTaskIdentity) {
    $PrivateKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    if (-not $PrivateKey) {
        throw "Could not open the private key for certificate '$($Cert.Thumbprint)'."
    }

    $PrivateKeyPaths = @()
    try {
        if ($PrivateKey -is [System.Security.Cryptography.RSACng]) {
            $PrivateKeyName = $PrivateKey.Key.UniqueName
            $PrivateKeyProviderName = $PrivateKey.Key.Provider.Provider
            $PrivateKeyPaths = @(
                (Join-Path "$env:ProgramData\Microsoft\Crypto\Keys" $PrivateKeyName)
                (Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $PrivateKeyName)
            )
        }
        elseif ($PrivateKey -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $PrivateKeyName = $PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName
            $PrivateKeyProviderName = $PrivateKey.CspKeyContainerInfo.ProviderName
            $PrivateKeyPaths = @(
                (Join-Path "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys" $PrivateKeyName)
                (Join-Path "$env:ProgramData\Microsoft\Crypto\Keys" $PrivateKeyName)
            )
        }
        else {
            throw "Unsupported private-key provider '$($PrivateKey.GetType().FullName)'; cannot safely grant task-account access."
        }
    }
    finally {
        $PrivateKey.Dispose()
    }

    $PrivateKeyPath = $PrivateKeyPaths |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
    if (-not $PrivateKeyPath) {
        throw "Could not locate private-key file '$PrivateKeyName' for provider '$PrivateKeyProviderName'. Checked: $($PrivateKeyPaths -join ', ')."
    }

    $IcaclsPath = Join-Path $env:SystemRoot "System32\icacls.exe"
    $PrivateKeyAclRule = "*$($TaskAccountSid):(R)"
    $AclOutput = & $IcaclsPath $PrivateKeyPath /grant:r $PrivateKeyAclRule 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to grant '$TaskPrincipalUserId' read access to the certificate private key: $($AclOutput -join ' ')"
    }

    $AuditDirectoryAclRule = "*$($TaskAccountSid):(OI)(CI)M"
    $AclOutput = & $IcaclsPath $AuditDir /grant:r $AuditDirectoryAclRule 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to grant '$TaskPrincipalUserId' Modify access to '$AuditDir': $($AclOutput -join ' ')"
    }

    Write-Host "Granted '$TaskPrincipalUserId' read access to the certificate private key and Modify access to '$AuditDir'." -ForegroundColor Green
}

Write-Host "`n======================================================================" -ForegroundColor Yellow
if ($NewCertificateCreated) {
    Write-Host "NEW CERTIFICATE GENERATED" -ForegroundColor Yellow
    Write-Host "Upload the new public certificate to Entra ID and update Tenant.CertificateThumbprint in TenantConfigAudit.config.psd1 before the scheduled task runs." -ForegroundColor Red
}
else {
    Write-Host "EXISTING CERTIFICATE REUSED" -ForegroundColor Green
}
Write-Host "Certificate Thumbprint : $($Cert.Thumbprint)" -ForegroundColor White
Write-Host "Public Key Exported To : $CerPath" -ForegroundColor White
Write-Host "NEXT STEP: Upload '$CerPath' to your Entra ID App Registration and" -ForegroundColor Cyan
Write-Host "update Tenant.CertificateThumbprint in TenantConfigAudit.config.psd1 with the thumbprint above." -ForegroundColor Cyan
Write-Host "======================================================================`n" -ForegroundColor Yellow

# ==============================================================================
# 5. REGISTER WINDOWS SCHEDULED TASK (RUNS EVERY 4 WEEKS ON MONDAY AT 3:00 AM)
# ==============================================================================
if ($RegisterTask) {
    $PwshPath = (Get-Command pwsh.exe).Source
    $Action    = New-ScheduledTaskAction -Execute $PwshPath -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$MainScriptPath`""
    $Trigger   = New-ScheduledTaskTrigger -Weekly -WeeksInterval 4 -DaysOfWeek Monday -At 3:00AM
    $Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)

    if ($ExistingTask -and -not $ReplaceExistingTask) {
        $ExistingAction = ($ExistingTask.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "
        Write-Warning "Scheduled Task '$TaskName' already exists and was left unchanged. Existing action: $ExistingAction. Set `$ReplaceExistingTask = `$true to replace its action, trigger, principal, and settings."
    }
    else {
        if ($TaskAccountType -eq "SYSTEM") {
            $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
            Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
            $RegisteredIdentity = "SYSTEM"
        }
        elseif ($TaskAccountType -eq "gMSA") {
            $Principal = New-ScheduledTaskPrincipal -UserId $TaskServiceAccount -LogonType Password -RunLevel Limited
            Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
            $RegisteredIdentity = $TaskServiceAccount
        }
        else {
            if (-not $TaskCredential) {
                $TaskCredential = Get-Credential -UserName $TaskPrincipalUserId -Message "Enter the current password for the local task account. Task Scheduler will store it securely; it is not written to the configuration file."
                if (-not $TaskCredential) {
                    throw "A password is required to register the scheduled task as '$TaskPrincipalUserId'."
                }
                if ($TaskCredential.UserName -ine $TaskPrincipalUserId) {
                    throw "Enter credentials for '$TaskPrincipalUserId' to register the scheduled task."
                }
                if ($TaskCredential.Password.Length -eq 0) {
                    throw "The local task account password cannot be empty."
                }
            }

            $PasswordPointer = [IntPtr]::Zero
            $TaskPassword = $null
            try {
                $PasswordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($TaskCredential.Password)
                $TaskPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($PasswordPointer)
                Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -User $TaskPrincipalUserId -Password $TaskPassword -RunLevel Limited -Force | Out-Null
            }
            finally {
                if ($PasswordPointer -ne [IntPtr]::Zero) {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($PasswordPointer)
                }
                $TaskPassword = $null
            }
            $RegisteredIdentity = $TaskPrincipalUserId
        }

        Write-Host "Registered Scheduled Task '$TaskName' as $RegisteredIdentity using $PwshPath." -ForegroundColor Green
    }
}
