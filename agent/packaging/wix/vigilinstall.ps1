<#
.SYNOPSIS
    Vigil agent install helper for the Windows MSI.
.DESCRIPTION
    Runs as a custom action from Product.wxs, as SYSTEM:

      -Phase Install    locks C:\ProgramData\Vigil, writes agent.yml from the
                        MSI's properties when there is none, and creates the
                        vigil-agent service.
      -Phase Rollback   removes the service this install created.
      -Phase Uninstall  removes the service, config and state, the same result
                        as server/templates/agent_uninstall.ps1.

    Plain ASCII only: Windows PowerShell reads a file without a BOM in the
    machine's own code page, where a long dash can end a string.

    What it did is in C:\ProgramData\Vigil\install.log; the key never is.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet("Install", "Rollback", "Uninstall")][string]$Phase,
    # Only Product.wxs's first install passes it. A repair, which any user can
    # start, must not take anything from the environment.
    [switch]$FromProperties
)

$ErrorActionPreference = "Stop"

# From the environment, not the command line: Windows PowerShell writes its own
# command line to an event log that every user can read.
$Server = $ServerKey = $EnrollKey = $Site = ""
if ($FromProperties) {
    $Server    = "$env:VIGIL_SERVER"
    $ServerKey = "$env:VIGIL_SERVER_KEY"
    $EnrollKey = "$env:VIGIL_ENROLL_KEY"
    $Site      = "$env:VIGIL_SITE"
}
Remove-Item Env:VIGIL_ENROLL_KEY -ErrorAction SilentlyContinue

$InstallDir  = Join-Path $env:ProgramFiles "Vigil"
$ConfigDir   = Join-Path $env:ProgramData "Vigil"
$ConfigPath  = Join-Path $ConfigDir "agent.yml"
$DataDir     = Join-Path $ConfigDir "data"
$ScriptsDir  = Join-Path $ConfigDir "scripts"
$LogPath     = Join-Path $ConfigDir "agent.log"
$ServiceName = "vigil-agent"
$CreatedMark = Join-Path $ConfigDir "service-created-by-msi"
$script:Log  = @()

function Say([string]$Text) { $script:Log += "$(Get-Date -Format s) $Phase $Text" }
function Save-Log {
    # Only into the folder once it is locked: never through a link a user left.
    try { [System.IO.File]::AppendAllLines((Join-Path $ConfigDir "install.log"), [string[]]$script:Log) } catch { }
}
trap {
    Say "FAILED: $_"
    if ($script:Locked) { Save-Log }
    exit 1
}
# SIDs, not names: group names are localised. Same tree, same lock as
# server/templates/agent_install.ps1 (SEC-2) - read its comments for the why;
# the agent re-checks every script at execution time (vigil_agent/scripttrust.py),
# so what this narrows is the window, not the guarantee.
$Admins = "*S-1-5-32-544"

function Invoke-AclStep {
    & icacls.exe @args | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not secure $ConfigDir (icacls $($args -join ' ') exited $LASTEXITCODE)."
    }
}

function Test-Link([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return ($null -ne $item) -and [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

$Trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
# Write-type rights (the same set vigil_agent/scripttrust.py checks).
$WriteMask = 0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000

function Test-Untrusted([string]$Path, [string[]]$Allow = $Trusted) {
    $sid = [System.Security.Principal.SecurityIdentifier]
    $acl = Get-Acl -LiteralPath $Path
    if ($Allow -notcontains $acl.GetOwner($sid).Value) { return $true }
    foreach ($rule in $acl.GetAccessRules($true, $true, $sid)) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (($Allow -notcontains $rule.IdentityReference.Value) -and ([int64]$rule.FileSystemRights -band $WriteMask)) { return $true }
    }
    return $false
}

# agent.yml and data\ say which server the agent obeys. A file there is kept when
# it comes from an administrator or the agent's own service account. Anyone
# else's is set aside, and the install starts from a fresh config.
$KeepFrom = @($Trusted)
if ("$(& sc.exe showsid $ServiceName)" -match 'S-1-5-80-[0-9-]+') { $KeepFrom += $Matches[0] }
try { $KeepFrom += @(Get-LocalGroupMember -SID "S-1-5-32-544" | ForEach-Object { $_.SID.Value }) } catch { }

# A script under scripts\ that a non-administrator can change is the user's,
# not the agent's: quarantine it rather than adopt it (agent_install.ps1).
function Move-ToQuarantine([string]$Path) {
    $rel = $Path.Substring($ConfigDir.Length).TrimStart('\')
    $dest = Join-Path $script:Quarantine $rel
    try {
        New-Item -ItemType Directory -Force -Path (Split-Path $dest -Parent) | Out-Null
        Move-Item -LiteralPath $Path -Destination $dest -ErrorAction Stop
        Say "Quarantined a file a non-administrator could change: $Path"
    } catch {
        try {
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
            Say "Deleted a file a non-administrator could change (it could not be moved): $Path"
        } catch {
            throw "A file under $ConfigDir is not an administrator's and can be neither moved nor deleted: $Path"
        }
    }
}

# One item at a time, folder locked before it is listed, links deleted and
# never entered. icacls /T follows junctions even with /L, so it is not used.
function Lock-Tree([string]$Root) {
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $dir = $pending.Pop()
        foreach ($child in Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) {
            if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                if ($child.PSIsContainer) { [System.IO.Directory]::Delete($child.FullName) }
                else { [System.IO.File]::Delete($child.FullName) }
                Say "Removed a link someone planted in the agent's folder: $($child.FullName)"
                continue
            }
            $inScripts = $child.FullName.StartsWith($ScriptsDir + '\', [System.StringComparison]::OrdinalIgnoreCase)
            $decides = ($child.FullName -eq $ConfigPath) -or
                $child.FullName.StartsWith($DataDir + '\', [System.StringComparison]::OrdinalIgnoreCase)
            if (-not $child.PSIsContainer -and (($inScripts -and (Test-Untrusted $child.FullName)) -or
                    ($decides -and (Test-Untrusted $child.FullName $KeepFrom)))) {
                Move-ToQuarantine $child.FullName
                continue
            }
            Invoke-AclStep $child.FullName /setowner $Admins /L
            Invoke-AclStep $child.FullName /reset /L
            if ($child.PSIsContainer) { $pending.Push($child.FullName) }
        }
    }
}

function Stop-VigilService {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    if ($svc.Status -eq "Running") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        # The service releases its files on stop; deleting or re-pointing while
        # it holds them leaves a half-removed install.
        for ($i = 0; $i -lt 20; $i++) {
            if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status -eq "Stopped") { break }
            Start-Sleep -Seconds 1
        }
    }
    & sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

if ($Phase -eq "Rollback") {
    if (Test-Path -LiteralPath $CreatedMark) {
        Stop-VigilService
        Remove-Item -LiteralPath $CreatedMark -Force
    } else {
        Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
    }
    exit 0
}

if ($Phase -eq "Uninstall") {
    Stop-VigilService
    # The agent may have updated itself, so files the MSI does not know about
    # can be there, and leftovers from an update that was interrupted.
    foreach ($stray in @($InstallDir, "$InstallDir.new", "$InstallDir.old",
                         (Join-Path $env:ProgramFiles "vigil-agent-update.cmd"))) {
        if (Test-Path -LiteralPath $stray) { Remove-Item -LiteralPath $stray -Recurse -Force -ErrorAction SilentlyContinue }
    }
    foreach ($own in @($CreatedMark, (Join-Path $ConfigDir "install.log"))) {
        if (Test-Path -LiteralPath $own) { Remove-Item -LiteralPath $own -Force }
    }
    if (Test-Path $ConfigPath) { Remove-Item -Force $ConfigPath }
    if (Test-Path $LogPath)    { Remove-Item -Force $LogPath }
    if (Test-Path $DataDir)    { Remove-Item -Recurse -Force $DataDir }
    # Only when empty: an operator may keep scripts for execute_script in it.
    if ((Test-Path $ConfigDir) -and -not (Get-ChildItem $ConfigDir -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -Force $ConfigDir
    }
    exit 0
}

# --- Install ---

if (Test-Link $ConfigDir) {
    [System.IO.Directory]::Delete($ConfigDir)
    Say "Removed a link someone planted at $ConfigDir"
}
New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
Invoke-AclStep $ConfigDir /setowner $Admins /L
Invoke-AclStep $ConfigDir /inheritance:r /grant "*S-1-5-18:(OI)(CI)(F)" /grant "$($Admins):(OI)(CI)(F)" /grant "*S-1-5-32-545:(RX)" /L
# A name nobody could have planted a link under, made new now that the folder is locked.
$script:Quarantine = Join-Path $ConfigDir ("quarantine-" + (Get-Date -Format "yyyyMMddHHmmss") + "-" + [guid]::NewGuid().ToString("N"))
$script:Locked = $true
Lock-Tree $ConfigDir
New-Item -ItemType Directory -Force -Path $DataDir    | Out-Null
New-Item -ItemType Directory -Force -Path $ScriptsDir | Out-Null
# The same plain shapes as agent_install.ps1: these go into YAML.
# After the lock, so that a refusal can be read in install.log.
$HasConfig = Test-Path -LiteralPath $ConfigPath
if (-not $HasConfig -and $Server -notmatch '^https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+$') {
    throw "VIGIL_SERVER must be an http(s):// URL without spaces or quotes."
}
if ($EnrollKey -and $EnrollKey -notmatch '^[A-Za-z0-9_-]{16,128}$') {
    throw "VIGIL_ENROLL_KEY must be 16-128 letters, digits, '-' or '_'."
}
if ($ServerKey -and $ServerKey -notmatch '^[A-Za-z0-9+/]{43}=$') {
    throw "VIGIL_SERVER_KEY is not a Vigil server key. Copy it from Settings, Distribution."
}
if ($Site -and $Site -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$') {
    throw "VIGIL_SITE must be 1-60 letters, digits, spaces, '.', '_' or '-'."
}

if (-not (Test-Path $LogPath)) { New-Item -ItemType File -Path $LogPath | Out-Null }

function Write-ConfigText([string]$Text) {
    # No BOM: on PowerShell 5.1 Set-Content -Encoding UTF8 writes one, and the
    # BOM becomes part of the first YAML key - the agent then reads no
    # server_url and exits against a config that plainly has one.
    [System.IO.File]::WriteAllText($ConfigPath, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

if (-not (Test-Path $ConfigPath)) {
    # Generate the token; a key enrolls hosts that each keep
    # their own identity. A credential, so not Get-Random.
    $rngBytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($rngBytes) } finally { $rng.Dispose() }
    $token = -join ($rngBytes | ForEach-Object { $_.ToString("x2") })

    # Single-quoted paths: a double-quoted YAML scalar processes backslash
    # escapes like JSON and dies on \P and \V.
    $lines = @(
        "server_url: `"$Server`"",
        "agent_token: `"$token`"",
        "mode: monitor",
        "checkin_interval: 30",
        "data_dir: '$DataDir'"
    )
    if ($EnrollKey) { $lines += "enroll_key: `"$EnrollKey`"" }
    if ($Site)      { $lines += @("tags:", "  - 'site:$Site'") }
    $lines += @(
        "# Actions a managed-mode agent may run. Monitor mode ignores this list;",
        "# these defaults are read-only, so switching to managed can hunt and",
        "# inventory at once (same list as agent_install.ps1).",
        "allowlist:",
        "  - app_inventory",
        "  - check_service",
        "  - container_logs",
        "  - hunt_content",
        "  - hunt_file",
        "  - hunt_package",
        "  - hunt_port",
        "  - hunt_process",
        "  - hunt_registry",
        "  - hunt_service"
    )
    Write-ConfigText (($lines -join "`r`n") + "`r`n")
    Say "Config written to $ConfigPath with a generated agent token."
} elseif ($EnrollKey) {
    # Re-adding a machine, or converting a per-host install to a fleet one:
    # keep the config (and with it the agent's identity) but take the key the
    # deployment handed in, exactly as agent_install.ps1 re-applies its env.
    $cfgText = [System.IO.File]::ReadAllText($ConfigPath)
    if ($cfgText -match '(?m)^enroll_key:') {
        $cfgText = $cfgText -replace '(?m)^enroll_key:[^\r\n]*', "enroll_key: `"$EnrollKey`""
    } else {
        if ($cfgText -and -not $cfgText.EndsWith("`n")) { $cfgText += "`r`n" }
        $cfgText += "enroll_key: `"$EnrollKey`"`r`n"
    }
    Write-ConfigText $cfgText
    Say "Existing config kept; enroll key refreshed from VIGIL_ENROLL_KEY."
}
# As agent_install.ps1: with the key the agent accepts only this server.
if ($ServerKey) {
    $cfgText = [System.IO.File]::ReadAllText($ConfigPath)
    if ($cfgText -match '(?m)^server_public_key:') {
        $cfgText = $cfgText -replace '(?m)^server_public_key:[^\r\n]*', "server_public_key: `"$ServerKey`""
    } else {
        if (-not $cfgText.EndsWith("`n")) { $cfgText += "`r`n" }
        $cfgText += "server_public_key: `"$ServerKey`"`r`n"
    }
    Write-ConfigText $cfgText
} elseif (-not $HasConfig) {
    Say "WARNING: no VIGIL_SERVER_KEY: the agent will trust the first server that answers at $Server."
}
if (Test-Path $ConfigPath) {
    Invoke-AclStep $ConfigPath /inheritance:r /grant "*S-1-5-18:(F)" /grant "*S-1-5-32-544:(F)" /L
}

# The service: --service is what makes the onedir executable host it through
# vigil_agent/winservice.py - without it the SCM starts a console process that
# never calls StartServiceCtrlDispatcher and fails with 1053. -c explicitly, so
# the service does not depend on default-path resolution. Both mirror
# agent_install.ps1.
$exe = Get-Item -LiteralPath (Join-Path $InstallDir "vigil-agent-windows-amd64.exe") -ErrorAction SilentlyContinue
if (-not $exe) {
    throw "No vigil-agent-windows-amd64.exe under $InstallDir."
}
Remove-Item -LiteralPath $CreatedMark -Force -ErrorAction SilentlyContinue
if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    New-Item -ItemType File -Path $CreatedMark | Out-Null
}
Stop-VigilService

$BinPathQuoted = '"\"' + $exe.FullName + '\" --service -c \"' + $ConfigPath + '\""'

# Mirror install.ps1 / install.sh: monitor mode gives up privilege,
# task-executing modes cannot. The MSI installs monitor mode; agent.yml's
# mode:, or one kept from a previous install, decides the account.
$AgentMode = "monitor"
if (Test-Path $ConfigPath) {
    $modeLine = Select-String -Path $ConfigPath -Pattern '^\s*mode:\s*(\S+)' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($modeLine) { $AgentMode = $modeLine.Matches[0].Groups[1].Value.Trim('"').Trim("'") }
}

if ($AgentMode -eq "monitor") {
    $ServiceAccount = "NT SERVICE\$ServiceName"
    # sc's binPath is one argument, so the inner quotes are escaped for cmd,
    # and sc's parser is fed through cmd.exe for the space in the account name.
    $create = 'sc create ' + $ServiceName + ' binPath= ' + $BinPathQuoted + ' start= auto obj= "' + $ServiceAccount + '" DisplayName= "Vigil Monitoring Agent"'
    cmd.exe /c $create | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Say "Could not create the service under a virtual account; falling back to LocalSystem."
        cmd.exe /c ('sc create ' + $ServiceName + ' binPath= ' + $BinPathQuoted + ' start= auto DisplayName= "Vigil Monitoring Agent"') | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe could not create the vigil-agent service." }
        $ServiceAccount = "LocalSystem"
    } else {
        Invoke-AclStep $ConfigPath /grant "$($ServiceAccount):(R)" /L
        Invoke-AclStep $LogPath /grant "$($ServiceAccount):(M)" /L
        Invoke-AclStep $DataDir /inheritance:r /grant "*S-1-5-18:(OI)(CI)(F)" /grant "*S-1-5-32-544:(OI)(CI)(F)" /grant "$($ServiceAccount):(OI)(CI)(M)" /L
        # A onedir build is an exe plus _internal; granting the exe alone
        # starts a process that dies because it cannot load anything beside it.
        & icacls.exe $InstallDir /grant "$($ServiceAccount):(OI)(CI)(RX)" /T | Out-Null
        # Performance counters (PDH) need Performance Monitor Users (S-1-5-32-558).
        Add-LocalGroupMember -SID S-1-5-32-558 -Member $ServiceAccount -ErrorAction SilentlyContinue
    }
} else {
    cmd.exe /c ('sc create ' + $ServiceName + ' binPath= ' + $BinPathQuoted + ' start= auto DisplayName= "Vigil Monitoring Agent"') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe could not create the vigil-agent service." }
    $ServiceAccount = "LocalSystem"
    Invoke-AclStep $DataDir /inheritance:r /grant "*S-1-5-18:(OI)(CI)(F)" /grant "*S-1-5-32-544:(OI)(CI)(F)" /L
}
& sc.exe description $ServiceName "Vigil agent - outbound-only monitoring and managed tasks." | Out-Null
& sc.exe failure $ServiceName reset= 60 actions= restart/10000/restart/10000/restart/30000 | Out-Null

# Start, and say plainly if it did not. A failed start is not rolled back:
# rollback would delete the freshly installed files while leaving a service
# pointed at them, which is a worse machine than one with an agent that starts
# on the next boot (start= auto).
Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$state = (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue).Status
if ($state -ne "Running") {
    Say "ERROR: the service was installed but did not start (state: $state)."
    Say "Check the System event log for Service Control Manager errors."
} else {
    Say "Vigil agent installed and started as $ServiceAccount."
}
Save-Log
exit 0
