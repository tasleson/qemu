param(
    [Parameter(Mandatory = $true)]
    [string]$PackagePath,

    [Parameter(Mandatory = $true)]
    [string]$InstallerName
)

$ErrorActionPreference = 'Stop'

$installerPath = Join-Path $PackagePath $InstallerName
if (-not (Test-Path -Path $installerPath -PathType Leaf)) {
    throw "Installer not found at $installerPath"
}

$logPath = Join-Path $env:TEMP 'virtio-win-guest-tools-install.log'
Write-Output "Installing virtio-win drivers and qemu-guest-agent from $installerPath..."

$proc = Start-Process -FilePath $installerPath `
    -ArgumentList @('/install', '/quiet', '/norestart', '/log', $logPath) `
    -Wait -PassThru

# 0 = success, 3010 = success (reboot required)
if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
    throw "virtio-win-guest-tools.exe failed with exit code $($proc.ExitCode) (see $logPath)"
}

Write-Output "virtio-win-guest-tools.exe finished with exit code $($proc.ExitCode)"

$qgaService = Get-Service -Name 'QEMU-GA' -ErrorAction SilentlyContinue
if ($null -eq $qgaService) {
    Write-Warning 'QEMU-GA service not found after virtio-win-guest-tools installation'
} else {
    Write-Output "QEMU-GA service registered (Status=$($qgaService.Status), StartType=$($qgaService.StartType))"
}
