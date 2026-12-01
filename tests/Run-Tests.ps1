# Self-contained tests for WinPrivAudit (no Pester needed). Run: powershell -File tests\Run-Tests.ps1
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\WinPrivAudit.ps1")

$script:passed = 0
$script:failed = @()
function Test([string]$Name, [scriptblock]$Body) {
    try { & $Body; $script:passed++; Write-Host "  ok    $Name" }
    catch { $script:failed += $Name; Write-Host "  FAIL  $Name : $($_.Exception.Message)" -ForegroundColor Red }
}
function Assert($Condition, [string]$Message = "assertion failed") { if (-not $Condition) { throw $Message } }

$sandbox = Join-Path ([IO.Path]::GetTempPath()) ("wpa-tests-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $sandbox | Out-Null
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User

function New-FolderWithAcl([string]$Name, [string[]]$Rules) {
    # Rules like "Allow:ReadAndExecute" or "Deny:WriteData", applied to the current user only, inheritance cut off
    $path = Join-Path $sandbox $Name
    New-Item -ItemType Directory -Path $path | Out-Null
    $acl = Get-Acl $path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($ace in @($acl.Access)) { [void]$acl.RemoveAccessRule($ace) }
    foreach ($rule in $Rules) {
        $type, $rights = $rule -split ':'
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, $rights, "None", "None", $type)))
    }
    Set-Acl -Path $path -AclObject $acl
    $path
}

Write-Host "WinPrivAudit tests (PowerShell $($PSVersionTable.PSVersion))"

# ---------------------------------------------------------------- ACL logic on real folders
Test "read-only folder is not writable" {
    $p = New-FolderWithAcl "ro" @("Allow:ReadAndExecute")
    Assert (-not (Test-PathWritable $p)) "expected not writable"
}
Test "modify folder is writable" {
    $p = New-FolderWithAcl "rw" @("Allow:Modify")
    Assert (Test-PathWritable $p) "expected writable"
}
Test "deny WriteData beats allow Modify" {
    $p = New-FolderWithAcl "deny" @("Allow:Modify", "Deny:WriteData")
    Assert (-not (Test-PathWritable $p)) "expected not writable"
}
Test "attribute-only right is not counted as writable" {
    $p = New-FolderWithAcl "attr" @("Allow:ReadAndExecute", "Allow:WriteAttributes")
    Assert (-not (Test-PathWritable $p)) "expected not writable"
}
Test "missing path is not writable" { Assert (-not (Test-PathWritable "C:\does\not\exist\x.exe")) }

# ---------------------------------------------------------------- command line parsing
Test "executable from quoted path with arguments" {
    Assert ((Get-ExecutablePath '"C:\Program Files\App\svc.exe" -k run') -eq 'C:\Program Files\App\svc.exe')
}
Test "executable from unquoted path with spaces and arguments" {
    Assert ((Get-ExecutablePath 'C:\Program Files\Vuln App\svc.exe --service') -eq 'C:\Program Files\Vuln App\svc.exe')
}
Test "environment variables are expanded" {
    Assert ((Get-ExecutablePath '%SystemRoot%\system32\svchost.exe -k netsvcs') -eq "$env:SystemRoot\system32\svchost.exe")
}

# ---------------------------------------------------------------- service checks with fake data
$services = @(
    [pscustomobject]@{ Name = "VulnSvc"; PathName = 'C:\Program Files\Vuln App\svc.exe'; StartName = "LocalSystem" },
    [pscustomobject]@{ Name = "SafeQuoted"; PathName = '"C:\Program Files\Good App\svc.exe"'; StartName = "LocalSystem" },
    [pscustomobject]@{ Name = "NoSpaces"; PathName = 'C:\Windows\system32\svchost.exe -k netsvcs'; StartName = "LocalSystem" },
    [pscustomobject]@{ Name = "UnquotedLocked"; PathName = 'C:\Program Files\Locked App\svc.exe'; StartName = "LocalSystem" }
)
$writableProgramFiles = { param($p) $p -eq 'C:\Program Files' -or $p -eq 'C:\Program Files\Vuln App' }
Test "unquoted path: plantable folder is high" {
    $f = @(Find-UnquotedServicePaths -Services $services[0] -IsWritable $writableProgramFiles)
    Assert ($f.Count -eq 1 -and $f[0].Severity -eq "high" -and $f[0].Detail -match 'C:\\Program Files\\Vuln\.exe') "got: $($f.Detail)"
}
Test "unquoted path: quoted and space-free paths are skipped" {
    Assert (@(Find-UnquotedServicePaths -Services $services[1..2] -IsWritable { $true }).Count -eq 0)
}
Test "unquoted path: nothing writable is low" {
    $f = @(Find-UnquotedServicePaths -Services $services[3] -IsWritable { $false })
    Assert ($f.Count -eq 1 -and $f[0].Severity -eq "low")
}
Test "writable service binary is high" {
    $f = @(Find-WritableServiceBinaries -Services $services -IsWritable { param($p) $p -eq 'C:\Program Files\Vuln App\svc.exe' })
    Assert ($f.Count -eq 1 -and $f[0].Title -match 'VulnSvc')
}
Test "writable service key is high" {
    $f = @(Find-WritableServiceKeys -ServiceNames "A", "B" -IsWritable { param($k) $k -like '*\B' })
    Assert ($f.Count -eq 1 -and $f[0].Title -match '^B ')
}

# ---------------------------------------------------------------- policy and secret checks
Test "token privileges: SeImpersonate flagged, harmless ones not" {
    $out = "SeShutdownPrivilege   Shut down the system   Disabled", "SeChangeNotifyPrivilege  Bypass traverse checking  Enabled", "SeImpersonatePrivilege  Impersonate a client after authentication  Enabled"
    $f = @(Find-TokenPrivileges -WhoamiPriv $out)
    Assert ($f.Count -eq 1 -and $f[0].Title -match 'SeImpersonatePrivilege')
}
Test "AlwaysInstallElevated needs both hives" {
    Assert (@(Find-AlwaysInstallElevated -Machine 1 -User 1).Count -eq 1)
    Assert (@(Find-AlwaysInstallElevated -Machine 1 -User 0).Count -eq 0)
}
Test "autologon password is reported but never printed" {
    $f = @(Find-AutologonPassword -Winlogon ([pscustomobject]@{ DefaultUserName = "kiosk"; DefaultDomainName = "SHOP"; DefaultPassword = "Hunter2!" }))
    Assert ($f.Count -eq 1 -and $f[0].Detail -notmatch 'Hunter2')
}
Test "stored credentials from cmdkey output" {
    $out = "Currently stored credentials:", "    Target: Domain:interactive=CORP\admin", "    Type: Domain Password"
    $f = @(Find-StoredCredentials -CmdkeyList $out)
    Assert ($f.Count -eq 1 -and $f[0].Detail -match 'CORP\\admin')
}
Test "unattend password and history secrets, without printing them" {
    $unattend = Join-Path $sandbox "Unattend.xml"
    '<unattend><AutoLogon><Password><Value>Secr3tPass</Value></Password></AutoLogon></unattend>' | Set-Content $unattend
    $history = Join-Path $sandbox "history.txt"
    "Get-ChildItem", '$p = ConvertTo-SecureString "Secr3tPass" -AsPlainText -Force' | Set-Content $history
    $f = @(Find-CredentialFiles -Candidates $unattend -HistoryFile $history)
    Assert ($f.Count -eq 2) "expected 2 findings, got $($f.Count)"
    Assert (($f | Where-Object Check -eq "Unattend file").Severity -eq "high")
    Assert ((($f.Detail) -join ' ') -notmatch 'Secr3tPass') "secret leaked into the report"
}
Test "UAC disabled is medium" {
    $f = @(Find-UacWeakness -Policy ([pscustomobject]@{ EnableLUA = 0; ConsentPromptBehaviorAdmin = 5 }))
    Assert ($f.Count -eq 1 -and $f[0].Severity -eq "medium")
}
Test "patch age" {
    Assert (@(Find-PatchAge -HotFixes ([pscustomobject]@{ HotFixID = "KB1"; InstalledOn = (Get-Date).AddDays(-100) })).Count -eq 1)
    Assert (@(Find-PatchAge -HotFixes ([pscustomobject]@{ HotFixID = "KB2"; InstalledOn = (Get-Date).AddDays(-5) })).Count -eq 0)
}
Test "scheduled task running as SYSTEM with a writable program" {
    $tasks = @(
        [pscustomobject]@{ TaskPath = "\"; TaskName = "Backup"; Principal = [pscustomobject]@{ UserId = "SYSTEM"; RunLevel = "Highest" }; Actions = @([pscustomobject]@{ Execute = 'C:\Tools\backup.exe' }) },
        [pscustomobject]@{ TaskPath = "\"; TaskName = "Mine"; Principal = [pscustomobject]@{ UserId = $me.Translate([Security.Principal.NTAccount]).Value; RunLevel = "Limited" }; Actions = @([pscustomobject]@{ Execute = 'C:\Tools\mine.exe' }) }
    )
    $f = @(Find-WritableTaskBinaries -Tasks $tasks -IsWritable { $true })
    Assert ($f.Count -eq 1 -and $f[0].Title -match 'Backup')
}
Test "writable machine autorun" {
    $f = @(Find-WritableAutoruns -Entries @{ "HKLM:\...\Run\Updater" = '"C:\Tools\updater.exe" /silent' } -IsWritable { param($p) $p -eq 'C:\Tools\updater.exe' })
    Assert ($f.Count -eq 1)
}

# ---------------------------------------------------------------- report
Test "findings are filtered by severity and sorted most severe first" {
    $all = @((New-Finding "B" "low" "l"), (New-Finding "A" "info" "i"), (New-Finding "C" "high" "h"), (New-Finding "D" "medium" "m"))
    $kept = @(Select-AuditFinding -Findings $all -MinSeverity "low")
    Assert ((($kept.Severity) -join ',') -eq 'high,medium,low') "got: $(($kept.Severity) -join ',')"
}
Test "report prints each finding with its fix and a summary line" {
    $f = @((New-Finding "UAC" "medium" "UAC is disabled" "EnableLUA=0" "Set EnableLUA to 1."))
    $out = (Write-AuditReport -Findings $f -Computer "LAB-01" -User "LAB-01\tester" 6>&1 | Out-String)
    Assert ($out -match 'WinPrivAudit on LAB-01 as LAB-01\\tester') "header: $out"
    Assert ($out -match '\[MEDIUM\] UAC: UAC is disabled' -and $out -match 'Fix: Set EnableLUA to 1\.') "finding: $out"
    Assert ($out -match 'Done: 1 finding\(s\): 1 medium\.') "summary: $out"
}
Test "clean report says zero findings" {
    $out = (Write-AuditReport -Findings @(Select-AuditFinding -Findings @()) -Computer "LAB-01" -User "x" 6>&1 | Out-String)
    Assert ($out -match 'Done: 0 finding\(s\)\.') "summary: $out"
}

# ---------------------------------------------------------------- the real thing, read-only
Test "full audit runs on this machine without errors" {
    $f = @(Invoke-WinPrivAudit -WarningVariable warnings -WarningAction SilentlyContinue)
    Assert ($warnings.Count -eq 0) "checks failed: $($warnings -join '; ')"
    foreach ($x in $f) { Assert ($x.Severity -in "high", "medium", "low", "info") "bad severity on $($x.Check)" }
}

# ---------------------------------------------------------------- cleanup and summary
& "$env:SystemRoot\System32\icacls.exe" $sandbox /reset /T /C /Q 2>$null | Out-Null
Remove-Item -Recurse -Force $sandbox -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "$script:passed passed, $($script:failed.Count) failed"
if ($script:failed.Count) { exit 1 }
