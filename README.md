# WinPrivAudit

[![test](https://github.com/Wh1teHatUn1c0rn/WinPrivAudit/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/WinPrivAudit/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/WinPrivAudit)](https://github.com/Wh1teHatUn1c0rn/WinPrivAudit/releases/latest)
[![powershell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-blue)](#usage)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](WinPrivAudit.ps1)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/WinPrivAudit)](LICENSE)

A read-only PowerShell audit of a Windows host for local privilege escalation paths: what the
current user could abuse to become administrator or SYSTEM. One script, no modules needed.

Only audit systems you own or are authorized to test. Nothing on the system is changed.

![WinPrivAudit report for a fictional lab workstation](docs/demo.svg)

The image shows a made-up lab host, not a real machine: [`docs/demo.ps1`](docs/demo.ps1) feeds the real checks and report code with fixture data.

## Checks

| Check | Severity |
|---|---|
| Dangerous token privileges (SeImpersonate, SeBackup, SeRestore, SeDebug, SeTakeOwnership, SeLoadDriver, SeManageVolume...) | high |
| Unquoted service paths, high only when a folder Windows tries is writable by you | high / low |
| Writable service binaries | high |
| Writable service registry keys (ImagePath hijack) | high |
| AlwaysInstallElevated set in both HKLM and HKCU | high |
| Autologon password in the registry (value never printed) | high |
| Writable scheduled-task programs that run as SYSTEM or elevated | high |
| Writable machine autorun programs | high |
| Unattend files with passwords; secrets in PowerShell history (contents never printed) | high / medium |
| Writable folders in the system PATH | medium |
| Saved Windows credentials (`cmdkey`) | medium |
| UAC disabled or silent elevation; remote UAC restrictions off | medium / low |
| No update installed for over 60 days | medium |
| LSASS not running as a protected process | low |

**How "writable" is decided:** from the ACLs, using your user and group SIDs. Only rights that let you plant or replace a file count: write data, change permissions, take ownership, and generic write or full control. A deny entry overrides an allow.

## Usage

Download `WinPrivAudit.ps1` from the [latest release](https://github.com/Wh1teHatUn1c0rn/WinPrivAudit/releases/latest), or clone the repository.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\WinPrivAudit.ps1                               # report low and above
.\WinPrivAudit.ps1 -MinSeverity info -OutFile findings.json
```

Run it as the low-privileged user you are assessing; run elevated, it describes an administrator.

The exit code is 1 when any high finding exists.

## Tests

```powershell
powershell -File tests\Run-Tests.ps1     # Windows PowerShell 5.1
pwsh -File tests\Run-Tests.ps1           # PowerShell 7
```

The 26 tests check the permission logic against real temporary folders with controlled ACLs: read-only, modify, deny-overrides-allow, and attribute-only. They also feed fake services, tasks, registry values and command output to every check, confirm secrets never reach the report, check the report's filtering, order and summary, and run the full audit on the machine. GitHub Actions runs them on Windows PowerShell 5.1 and PowerShell 7, with PSScriptAnalyzer.

## Verifying a download

Release files are built by GitHub Actions, which signs a record of how each one was built.
To check that a file you downloaded came from this repository's CI, use the GitHub CLI:

```bash
gh attestation verify WinPrivAudit.ps1 --repo Wh1teHatUn1c0rn/WinPrivAudit
```

## License

MIT, see [LICENSE](LICENSE).
