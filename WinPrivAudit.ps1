#Requires -Version 5.1
<#
.SYNOPSIS
    WinPrivAudit: read-only audit of a Windows host for local privilege escalation paths.

.DESCRIPTION
    Checks what the current user could abuse to become SYSTEM or administrator:
    token privileges, unquoted service paths, writable service binaries and service
    registry keys, AlwaysInstallElevated, autologon passwords, writable PATH folders,
    writable scheduled task and autorun binaries, unattend files with passwords,
    stored credentials, UAC settings and patch age.

    Nothing is changed on the system. Run it as the low-privileged user you are assessing.
    Only audit systems you own or are authorized to test.

.EXAMPLE
    .\WinPrivAudit.ps1
.EXAMPLE
    .\WinPrivAudit.ps1 -OutFile findings.json -MinSeverity medium
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    [ValidateSet("info", "low", "medium", "high")]
    [string]$MinSeverity = "low"
)

$script:SeverityRank = @{ high = 0; medium = 1; low = 2; info = 3 }
# Rights that let you plant or replace a file / repoint a key. Write, Modify and FullControl all contain
# WriteData; attribute-only rights are left out on purpose (they cannot hijack anything).
# 0x2 WriteData/CreateFiles (files) or SetValue (keys), 0x40000 ChangePermissions, 0x80000 TakeOwnership,
# 0x10000000 GENERIC_ALL, 0x40000000 GENERIC_WRITE
$script:WriteRights = [int64](0x2 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
$script:RegWriteRights = $script:WriteRights

function New-Finding {
    param([string]$Check, [string]$Severity, [string]$Title, [string]$Detail, [string]$Fix)
    [pscustomobject]@{ Check = $Check; Severity = $Severity; Title = $Title; Detail = $Detail; Remediation = $Fix }
}

# ---------------------------------------------------------------- identity and ACL helpers

function Get-CurrentSids {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sids = @($id.User.Value) + @($id.Groups | ForEach-Object { $_.Value })
    # well-known groups every interactive user belongs to
    $sids + @("S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4") | Select-Object -Unique
}

function Resolve-Sid([Security.Principal.IdentityReference]$Identity) {
    try { $Identity.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $null }
}

function Test-AclWritable {
    <# True when an allow ACE grants one of $Rights to one of $Sids and no deny ACE takes it away. #>
    param($Acl, [string[]]$Sids, $Rights)
    $allowed = $false
    foreach ($ace in $Acl.Access) {
        $sid = Resolve-Sid $ace.IdentityReference
        if (-not $sid -or $Sids -notcontains $sid) { continue }
        if (($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $rightsValue = if ($ace.PSObject.Properties["FileSystemRights"]) { $ace.FileSystemRights } else { $ace.RegistryRights }
        if (([int64]$rightsValue -band [int64]$Rights) -eq 0) { continue }
        if ($ace.AccessControlType -eq "Deny") { return $false }
        $allowed = $true
    }
    $allowed
}

function Test-PathWritable {
    param([string]$Path, [string[]]$Sids = (Get-CurrentSids))
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return $false }
    Test-AclWritable -Acl $acl -Sids $Sids -Rights $script:WriteRights
}

function Test-RegistryWritable {
    param([string]$Path, [string[]]$Sids = (Get-CurrentSids))
    try { $acl = Get-Acl -Path $Path -ErrorAction Stop } catch { return $false }
    Test-AclWritable -Acl $acl -Sids $Sids -Rights $script:RegWriteRights
}

function Get-ExecutablePath([string]$CommandLine) {
    <# The program a service or task command line actually starts. #>
    if (-not $CommandLine) { return $null }
    $cmd = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($cmd.StartsWith('"')) { return $cmd.Substring(1, $cmd.IndexOf('"', 1) - 1) }
    if ($cmd -match '^(.+?\.(exe|com|bat|cmd|ps1|dll))(\s|$)') { return $Matches[1] }
    ($cmd -split '\s+')[0]
}

# ---------------------------------------------------------------- checks (data is injectable for tests)

function Find-TokenPrivileges {
    param([string[]]$WhoamiPriv = (& "$env:SystemRoot\System32\whoami.exe" /priv 2>$null))
    $dangerous = @{
        SeImpersonatePrivilege        = "Potato-style attacks (PrintSpoofer, GodPotato) turn this into SYSTEM."
        SeAssignPrimaryTokenPrivilege = "Allows starting processes with another token; Potato attacks."
        SeBackupPrivilege             = "Reads any file, including the SAM and SYSTEM hives."
        SeRestorePrivilege            = "Writes any file, e.g. replacing a service binary."
        SeDebugPrivilege              = "Opens any process, e.g. dumping LSASS."
        SeTakeOwnershipPrivilege      = "Takes ownership of any file or key."
        SeLoadDriverPrivilege         = "Loads a vulnerable kernel driver."
        SeManageVolumePrivilege       = "Grants full control of C:\ via raw volume access."
    }
    foreach ($line in $WhoamiPriv) {
        $name = ($line -split '\s+')[0]
        if ($dangerous.ContainsKey($name)) {
            New-Finding "Token privileges" "high" "$name is held" $dangerous[$name] "Remove the privilege from this account unless it is a service that needs it."
        }
    }
}

function Find-UnquotedServicePaths {
    param($Services = (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue), [scriptblock]$IsWritable = { param($p) Test-PathWritable $p })
    foreach ($svc in $Services) {
        $path = [string]$svc.PathName
        if (-not $path -or $path.Trim().StartsWith('"')) { continue }
        $exe = Get-ExecutablePath $path
        if (-not $exe -or $exe -notmatch ' ' -or $exe -notmatch '\.exe$') { continue }
        # Windows tries C:\Program.exe, then C:\Program Files\Some.exe ... before the real binary
        $parts = $exe -split ' '
        $writable = @()
        for ($i = 0; $i -lt $parts.Count - 1; $i++) {
            $candidate = ($parts[0..$i] -join ' ')
            $folder = Split-Path -Path $candidate -Parent
            if ($folder -and (& $IsWritable $folder)) { $writable += "$candidate.exe" }
        }
        if ($writable) {
            New-Finding "Unquoted service path" "high" "$($svc.Name) can be hijacked" "Unquoted path '$exe'; you can create $($writable -join ', '). Runs as $($svc.StartName)." "Quote the ImagePath of the service."
        } else {
            New-Finding "Unquoted service path" "low" "$($svc.Name) has an unquoted path" "Unquoted path '$exe', but none of the folders Windows tries are writable by you." "Quote the ImagePath of the service."
        }
    }
}

function Find-WritableServiceBinaries {
    param($Services = (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue), [scriptblock]$IsWritable = { param($p) Test-PathWritable $p })
    foreach ($svc in $Services) {
        $exe = Get-ExecutablePath ([string]$svc.PathName)
        if ($exe -and (& $IsWritable $exe)) {
            New-Finding "Service binary" "high" "$($svc.Name) binary is writable" "You can replace $exe, which runs as $($svc.StartName)." "Remove write access for non-admin users on the binary and its folder."
        }
    }
}

function Find-WritableServiceKeys {
    param([string[]]$ServiceNames = ((Get-CimInstance Win32_Service -ErrorAction SilentlyContinue).Name), [scriptblock]$IsWritable = { param($p) Test-RegistryWritable $p })
    foreach ($name in $ServiceNames) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
        if (& $IsWritable $key) {
            New-Finding "Service registry" "high" "$name service key is writable" "You can change ImagePath under $key and restart the service as its account." "Restrict the key's ACL to administrators and SYSTEM."
        }
    }
}

function Find-AlwaysInstallElevated {
    param($Machine = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue).AlwaysInstallElevated,
          $User = (Get-ItemProperty "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue).AlwaysInstallElevated)
    if ($Machine -eq 1 -and $User -eq 1) {
        New-Finding "AlwaysInstallElevated" "high" "Any MSI installs as SYSTEM" "Both HKLM and HKCU set AlwaysInstallElevated=1, so a crafted .msi runs as SYSTEM." "Set AlwaysInstallElevated to 0 (or remove it) in both hives via Group Policy."
    }
}

function Find-AutologonPassword {
    param($Winlogon = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue))
    if ($Winlogon -and $Winlogon.DefaultPassword) {
        $user = "$($Winlogon.DefaultDomainName)\$($Winlogon.DefaultUserName)".Trim('\')
        New-Finding "Autologon" "high" "Autologon password stored in plain text" "Winlogon holds DefaultPassword for '$user' (value not shown)." "Remove DefaultPassword; use Sysinternals Autologon (LSA secret) if autologon is required."
    }
}

function Find-WritablePathFolders {
    param([string]$MachinePath = [Environment]::GetEnvironmentVariable("Path", "Machine"), [scriptblock]$IsWritable = { param($p) Test-PathWritable $p })
    foreach ($dir in ($MachinePath -split ';' | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } | Select-Object -Unique)) {
        if (& $IsWritable $dir) {
            New-Finding "System PATH" "medium" "Writable folder in the system PATH" "$dir is writable: a planted DLL or EXE can be loaded by services that search the PATH." "Remove write access for users, or remove the folder from the machine PATH."
        }
    }
}

function Find-WritableTaskBinaries {
    param($Tasks = (Get-ScheduledTask -ErrorAction SilentlyContinue), [scriptblock]$IsWritable = { param($p) Test-PathWritable $p })
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    foreach ($task in $Tasks) {
        $runAs = [string]$task.Principal.UserId
        $elevated = $task.Principal.RunLevel -eq "Highest" -or $runAs -match '^(SYSTEM|NT AUTHORITY\\SYSTEM|S-1-5-18|LOCAL SERVICE|NETWORK SERVICE|Administrators)$'
        if (-not $elevated -or $runAs -eq $me) { continue }
        foreach ($action in @($task.Actions)) {
            $exe = Get-ExecutablePath ([string]$action.Execute)
            if ($exe -and (& $IsWritable $exe)) {
                New-Finding "Scheduled task" "high" "$($task.TaskPath)$($task.TaskName) runs a writable program" "Replace $exe and it runs as $runAs." "Fix the ACL on $exe."
            }
        }
    }
}

function Find-WritableAutoruns {
    param([hashtable]$Entries = $null, [scriptblock]$IsWritable = { param($p) Test-PathWritable $p })
    if ($null -eq $Entries) {
        $Entries = @{}
        foreach ($key in "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run") {
            $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
            if ($props) { $props.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object { $Entries["$key\$($_.Name)"] = [string]$_.Value } }
        }
    }
    foreach ($name in $Entries.Keys) {
        $exe = Get-ExecutablePath $Entries[$name]
        if ($exe -and (& $IsWritable $exe)) {
            New-Finding "Autorun" "high" "Machine autorun program is writable" "$name starts $exe for every user who logs on, including administrators." "Fix the ACL on $exe."
        }
    }
}

function Find-CredentialFiles {
    param([string[]]$Candidates = @(
            "$env:SystemRoot\Panther\Unattend.xml", "$env:SystemRoot\Panther\Unattended.xml",
            "$env:SystemRoot\Panther\Unattend\Unattend.xml", "$env:SystemRoot\System32\Sysprep\unattend.xml",
            "$env:SystemRoot\System32\Sysprep\Panther\unattend.xml", "$env:SystemDrive\unattend.xml"),
          [string]$HistoryFile = $(try { (Get-PSReadLineOption -ErrorAction Stop).HistorySavePath } catch { "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" }))
    foreach ($file in $Candidates) {
        if (-not (Test-Path -LiteralPath $file)) { continue }
        $text = Get-Content -LiteralPath $file -Raw -ErrorAction SilentlyContinue
        if ($text -and $text -match '<Password>\s*<Value>\s*[^<\s]') {
            New-Finding "Unattend file" "high" "Readable unattend file with a password" "$file contains a <Password> value (often the local administrator's)." "Delete the file after deployment, or remove the credentials from it."
        } elseif ($text) {
            New-Finding "Unattend file" "info" "Unattend file present" "$file is readable but holds no password value." "Delete it if deployment is finished."
        }
    }
    if ($HistoryFile -and (Test-Path -LiteralPath $HistoryFile)) {
        $hits = @(Select-String -LiteralPath $HistoryFile -Pattern 'password|passwd|-Credential|ConvertTo-SecureString|net user .* /add|apikey|secret' -ErrorAction SilentlyContinue)
        if ($hits.Count) {
            New-Finding "PowerShell history" "medium" "Credentials may be in PowerShell history" "$($hits.Count) line(s) in $HistoryFile mention passwords or secrets (lines $(($hits.LineNumber | Select-Object -First 10) -join ', ')); contents not shown." "Remove secrets from the history file and pass credentials with Get-Credential or a vault."
        }
    }
}

function Find-StoredCredentials {
    param([string[]]$CmdkeyList = (& "$env:SystemRoot\System32\cmdkey.exe" /list 2>$null))
    $targets = @($CmdkeyList | Where-Object { $_ -match '^\s*Target:' } | ForEach-Object { ($_ -split ':', 2)[1].Trim() })
    if ($targets.Count) {
        New-Finding "Stored credentials" "medium" "$($targets.Count) saved Windows credential(s)" "cmdkey lists saved credentials for: $(($targets | Select-Object -First 5) -join '; '). 'runas /savecred' can reuse them." "Remove saved credentials that are not needed (cmdkey /delete)."
    }
}

function Find-UacWeakness {
    param($Policy = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue))
    if (-not $Policy) { return }
    if ($Policy.EnableLUA -eq 0) {
        New-Finding "UAC" "medium" "UAC is disabled" "EnableLUA=0: every administrator process runs fully elevated." "Set EnableLUA to 1."
    } elseif ($Policy.ConsentPromptBehaviorAdmin -eq 0) {
        New-Finding "UAC" "medium" "UAC elevates without prompting" "ConsentPromptBehaviorAdmin=0: admins are elevated silently, so any code they run is elevated." "Set ConsentPromptBehaviorAdmin to 2 (prompt on the secure desktop)."
    }
    if ($Policy.LocalAccountTokenFilterPolicy -eq 1) {
        New-Finding "UAC" "low" "Remote UAC restrictions are off" "LocalAccountTokenFilterPolicy=1: local admin accounts get full rights over the network (pass-the-hash)." "Remove LocalAccountTokenFilterPolicy or set it to 0."
    }
}

function Find-LsaProtection {
    param($Lsa = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue))
    if ($Lsa -and $Lsa.RunAsPPL -ne 1 -and $Lsa.RunAsPPL -ne 2) {
        New-Finding "LSA protection" "low" "LSASS is not a protected process" "RunAsPPL is not set, so an administrator can dump credentials from LSASS memory." "Enable LSA protection (RunAsPPL=1) after testing driver compatibility."
    }
}

function Find-PatchAge {
    param($HotFixes = (Get-HotFix -ErrorAction SilentlyContinue), [int]$MaxDays = 60)
    $dated = @($HotFixes | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
    if (-not $dated) { return }
    $days = [int]((Get-Date) - $dated[0].InstalledOn).TotalDays
    if ($days -gt $MaxDays) {
        New-Finding "Patching" "medium" "No update installed for $days days" "Latest hotfix $($dated[0].HotFixID) on $($dated[0].InstalledOn.ToString('yyyy-MM-dd')); known local privilege escalation CVEs may be unpatched." "Install the latest cumulative update."
    }
}

# ---------------------------------------------------------------- run

function Invoke-WinPrivAudit {
    [CmdletBinding()]
    param()
    $checks = "Find-TokenPrivileges", "Find-UnquotedServicePaths", "Find-WritableServiceBinaries", "Find-WritableServiceKeys",
              "Find-AlwaysInstallElevated", "Find-AutologonPassword", "Find-WritablePathFolders", "Find-WritableTaskBinaries",
              "Find-WritableAutoruns", "Find-CredentialFiles", "Find-StoredCredentials", "Find-UacWeakness",
              "Find-LsaProtection", "Find-PatchAge"
    foreach ($check in $checks) {
        Write-Verbose "Running $check"
        try { & $check } catch { Write-Warning "$check failed: $($_.Exception.Message)" }
    }
}

function Select-AuditFinding {
    <# Keeps findings at or above MinSeverity, most severe first. #>
    param([object[]]$Findings, [string]$MinSeverity = "low")
    @($Findings | Where-Object { $_ -and $script:SeverityRank[$_.Severity] -le $script:SeverityRank[$MinSeverity] } |
        Sort-Object { $script:SeverityRank[$_.Severity] }, Check)
}

function Write-AuditReport {
    param([object[]]$Findings, [string]$Computer = $env:COMPUTERNAME,
          [string]$User = [Security.Principal.WindowsIdentity]::GetCurrent().Name, [switch]$Elevated)
    $Findings = @($Findings | Where-Object { $_ })
    Write-Host "WinPrivAudit on $Computer as $User$(if ($Elevated) { ' (elevated: results describe an administrator)' })"
    foreach ($f in $Findings) {
        Write-Host ("[{0,-6}] {1}: {2}" -f $f.Severity.ToUpper(), $f.Check, $f.Title)
        Write-Host "         $($f.Detail)"
        Write-Host "         Fix: $($f.Remediation)"
    }
    $counts = $Findings | Group-Object Severity | ForEach-Object { "$($_.Count) $($_.Name)" }
    Write-Host "Done: $($Findings.Count) finding(s)$(if ($counts) { ': ' + ($counts -join ', ') })."
}

if ($MyInvocation.InvocationName -ne '.') {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $findings = @(Select-AuditFinding -Findings @(Invoke-WinPrivAudit) -MinSeverity $MinSeverity)
    Write-AuditReport -Findings $findings -Elevated:$admin
    if ($OutFile) {
        $findings | ConvertTo-Json -Depth 4 | Out-File -FilePath $OutFile -Encoding utf8
        Write-Host "Saved to $OutFile"
    }
    if (@($findings | Where-Object Severity -eq "high").Count) { exit 1 } else { exit 0 }
}
