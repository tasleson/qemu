param(
    [Parameter(Mandatory = $true)]
    [string]$PackagePath,

    [string]$InstallDir = 'C:\test'
)

$ErrorActionPreference = 'Stop'

$srcScript = Join-Path $PackagePath 'GetVioScsiTelemetry.ps1'
if (-not (Test-Path -Path $srcScript -PathType Leaf)) {
    throw "GetVioScsiTelemetry.ps1 not found in $PackagePath"
}

New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null
$destScript = Join-Path $InstallDir 'GetVioScsiTelemetry.ps1'
Copy-Item -Path $srcScript -Destination $destScript -Force

Write-Output "Installed vioscsi telemetry script to $destScript"
