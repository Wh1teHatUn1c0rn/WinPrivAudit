# Produces the README demo: the real checks and report code from WinPrivAudit.ps1, fed made-up data
# for a fictional lab workstation, so the image shows no details of any real machine.
# Run: powershell -NoProfile -File docs\demo.ps1
. (Join-Path $PSScriptRoot "..\WinPrivAudit.ps1")

$labWritable = @('C:\Acme Tools', 'C:\Backup\backup.exe', 'C:\Tools\bin')
$isWritable = { param($p) $labWritable -contains $p }.GetNewClosure()

$findings = @(
    Find-TokenPrivileges -WhoamiPriv @(
        "SeChangeNotifyPrivilege       Bypass traverse checking                   Enabled",
        "SeImpersonatePrivilege        Impersonate a client after authentication  Enabled")
    Find-UnquotedServicePaths -IsWritable $isWritable -Services @(
        [pscustomobject]@{ Name = "AcmeAgent"; PathName = 'C:\Acme Tools\Agent Service\agent.exe'; StartName = "LocalSystem" })
    Find-WritableTaskBinaries -IsWritable $isWritable -Tasks @(
        [pscustomobject]@{ TaskPath = "\Backup\"; TaskName = "Nightly"
            Principal = [pscustomobject]@{ UserId = "SYSTEM"; RunLevel = "Highest" }
            Actions = @([pscustomobject]@{ Execute = 'C:\Backup\backup.exe' }) })
    Find-WritablePathFolders -IsWritable $isWritable -MachinePath 'C:\Windows\system32;C:\Windows;C:\Tools\bin'
    Find-StoredCredentials -CmdkeyList @("Currently stored credentials:", "    Target: Domain:interactive=LAB\backup-admin")
    Find-LsaProtection -Lsa ([pscustomobject]@{ RunAsPPL = 0 })
)

Write-AuditReport -Findings (Select-AuditFinding -Findings $findings) -Computer "LAB-WS01" -User "LAB\svc-report"
