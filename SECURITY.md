# Security policy

## Reporting a vulnerability

Please report security issues through
[private vulnerability reporting](https://github.com/Wh1teHatUn1c0rn/WinPrivAudit/security/advisories/new)
rather than a public issue, and allow time for a fix before discussing it in the open.

Include the version (the release you downloaded), what you ran, and what happened.

## What counts

- Any change to the system. WinPrivAudit is read-only.
- A secret value appearing in the terminal, the report or the JSON output. Autologon and unattend passwords and PowerShell history lines are reported, never printed.
- A path you can write to reported as not writable, so a real escalation path goes unreported.

## What does not

- Findings on the machine you audited. Those are the report doing its job.
- `docs/demo.ps1` feeds made-up data for a fictional host. It is not a real machine.

Only use this on systems you own or are authorized to test.

## Supported versions

The latest release is supported. Fixes go to `main` and into the next release; older versions are not patched.
