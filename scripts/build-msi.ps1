<#
.SYNOPSIS
    Build the unsigned Vigil Agent MSI (issue #99).
.DESCRIPTION
    Packs a PyInstaller --onedir output with agent\packaging\wix\Product.wxs.
    Needs the WiX 5 command line:
        dotnet tool install --global wix --version 5.0.2
        wix extension add -g WixToolset.Util.wixext/5.0.2

    Refuses to run outside CI unless -AllowLocalBuild is passed. With -WhatIf
    it only prints the command.
.PARAMETER PayloadDir
    The --onedir output: vigil-agent-windows-amd64.exe and _internal.
.PARAMETER Version
    The agent's version (2027.1.0). Windows Installer allows no first number
    above 255, so the package carries it as 27.1.0.
.EXAMPLE
    scripts\build-msi.ps1 -WhatIf -AllowLocalBuild -PayloadDir agent\dist\vigil-agent-windows-amd64 -Version 2027.1.0
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$PayloadDir,
    [Parameter(Mandatory)][string]$Version,
    [string]$Product = (Join-Path $PSScriptRoot "..\agent\packaging\wix\Product.wxs"),
    [string]$OutFile = (Join-Path $PSScriptRoot "..\agent\dist\vigil-agent-windows-msi.msi"),
    [switch]$AllowLocalBuild
)

$ErrorActionPreference = "Stop"

if ($env:CI -ne "true" -and -not $AllowLocalBuild) {
    throw "Refusing to build an MSI locally: this artifact comes from CI. Pass -AllowLocalBuild if you really mean it."
}
if ($Version -notmatch '^20(\d\d)\.(\d{1,3})\.(\d{1,5})(-.*)?$' -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535) {
    throw "Version '$Version' is not an agent version like 2027.1.0."
}
$MsiVersion = "$([int]$Matches[1]).$([int]$Matches[2]).$([int]$Matches[3])"

$Product    = (Resolve-Path $Product).Path
$PayloadDir = (Resolve-Path $PayloadDir).Path
$OutFile    = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)

# A --onefile exe cannot host the service (SCM error 1053).
foreach ($need in "vigil-agent-windows-amd64.exe", "_internal") {
    if (-not (Test-Path (Join-Path $PayloadDir $need))) {
        throw "No $need in $PayloadDir - pass the --onedir build output."
    }
}

$build = @(
    "build", $Product, "-arch", "x64", "-ext", "WixToolset.Util.wixext",
    "-d", "Version=$MsiVersion",
    "-d", "SourceDir=$(Split-Path $Product -Parent)",
    "-d", "PayloadDir=$PayloadDir",
    "-pdbtype", "none", "-out", $OutFile
)
if ($PSCmdlet.ShouldProcess("wix $($build -join ' ')", "run")) {
    & wix @build
    if ($LASTEXITCODE -ne 0) { throw "wix build failed (exit $LASTEXITCODE)." }
    Write-Host "MSI unsigned, by product decision (issue #99)."
    Write-Host "Built $OutFile (agent $Version, package $MsiVersion)"
}
