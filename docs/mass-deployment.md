# Mass deployment: Group Policy, Intune and SCCM

One Windows MSI that installs the agent unattended and enrolls each machine with
a site enrollment key.

> **The MSI is unsigned.** See [Being unsigned](#being-unsigned).

## The package

| | |
|---|---|
| Get it | Settings → Distribution → **MSI**, or `/agent/download/windows-msi/` on your server |
| Installs to | `C:\Program Files\Vigil`, for the whole machine, x64 |
| Service | `vigil-agent`, starts with Windows, as the low-privilege account `NT SERVICE\vigil-agent` |
| Config | `C:\ProgramData\Vigil\agent.yml`, in monitor mode. Kept by upgrades |
| Log | `C:\ProgramData\Vigil\install.log` says why an install failed. The key is never written to it |

| Property | Meaning |
|---|---|
| `VIGIL_SERVER` | Your server, such as `https://vigil.example.com`. Required on a machine without an agent |
| `VIGIL_SERVER_KEY` | Your server's public key, so the agent obeys only this server. Always set it. Without it the agent trusts the first server that answers |
| `VIGIL_ENROLL_KEY` | An enrollment key from Settings → Enrollment Keys |
| `VIGIL_SITE` | Optional. Adds the tag `site:<name>` to the host |

```
msiexec /i vigil-agent-windows-msi.msi /qn VIGIL_SERVER=https://vigil.example.com VIGIL_SERVER_KEY=<public key> VIGIL_ENROLL_KEY=<key> VIGIL_SITE=berlin
```

Settings → Distribution shows this command with your address and public key filled
in.

## The enrollment key

1. Create a key under Settings → Enrollment Keys. Give it a maximum number of
   uses and an expiry date, and leave automatic approval off.
2. Roll out the MSI with it.
3. Approve the machines that appear on the Hosts page. You can select many at once.
4. Revoke the key when the rollout is done. Machines already enrolled keep
   working: each has its own token.

**Treat the key as something your users can read.** Windows shows command lines
to administrators, a Group Policy script is readable by every account in the
domain, and the key stays in `agent.yml`, which only administrators can open.
With automatic approval off, a leaked key only lets someone add a machine to the
list of hosts waiting for you.

## Group Policy

Software Installation in Group Policy cannot pass properties to an MSI, so use a
startup script. Put the MSI on a share that **Domain Computers** can read, then
add this under Computer Configuration → Policies → Windows Settings → Scripts →
Startup → PowerShell Scripts:

```powershell
$want = '27.1.0'   # the version of the MSI on the share, see "Upgrades and removal"
$have = Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\* |
    Where-Object DisplayName -eq 'Vigil Agent' | Select-Object -First 1
if (-not $have -or [version]$have.DisplayVersion -lt [version]$want) {
    Start-Process msiexec.exe -Wait -ArgumentList '/i "\\dc01\deploy$\vigil-agent-windows-msi.msi" VIGIL_SERVER=https://vigil.example.com VIGIL_SERVER_KEY=<public key> VIGIL_ENROLL_KEY=<key> /qn'
}
```

The script does nothing on a machine that already has that version. To upgrade,
replace the file on the share and raise `$want`.

## Microsoft Intune

Add it as a **Windows app (Win32)**, packed with Microsoft's Win32 Content Prep Tool:

- Install command: the `msiexec /i` line above
- Uninstall command: `msiexec /x {product code} /qn` (Intune fills the code in)
- Install behavior: System
- Detection rule: MSI, with the product version check set to "greater than or
  equal to". Upgrade with a new app that supersedes this one.

## SCCM / Configuration Manager

Create an application with an MSI deployment type and set its installation
program to the `msiexec /i` line above. Choose "Install for system" and "Whether
or not a user is logged on". The product code and version are read from the file.

## Upgrades and removal

- The MSI installs agents in monitor mode, and those cannot update themselves:
  roll out the new MSI the way you rolled out the first. No properties are
  needed, and the machine keeps its identity and settings. If an upgrade fails,
  the old agent is put back.
- Once you switch a machine to managed mode, Vigil can update it.
- The MSI can be installed over an agent from the PowerShell installer, which
  keeps its settings too.
- Windows shows version 2027.1.0 as 27.1.0, because an MSI's first number cannot
  go above 255.
- Uninstalling removes the service, the config and the agent's token. Reject or
  delete the host in Vigil as well.

## Being unsigned

- Group Policy and SCCM install it as usual.
- Intune installs it as a Win32 app. A policy that requires signed software
  (WDAC or AppLocker) blocks it until you allow it by its hash. Do not allow a
  whole folder instead.
- SmartScreen warns someone who downloads the MSI in a browser and opens it.
- Compare the file with `SHA256SUMS` of the release, which is signed.

## Mode and server key

- The MSI always sets monitor mode, so a shared key never hands out the right to
  run tasks. `docs/AGENT-PRIVILEGES.md` explains how to switch a machine.
- With `VIGIL_SERVER_KEY` the agent accepts only your server. After a planned
  change of the server's key, roll the MSI out again with the new one.
- A config that someone other than an administrator could have written is set
  aside in `C:\ProgramData\Vigil\quarantine-…`, and the install starts fresh.

## Building it

CI builds it, installs it and removes it again on every run. On a Windows
machine with the .NET SDK:

```powershell
dotnet tool install --global wix --version 5.0.2
wix extension add -g WixToolset.Util.wixext/5.0.2
scripts\build-msi.ps1 -AllowLocalBuild -PayloadDir agent\dist\vigil-agent-windows-amd64 -Version 2027.1.0
```
