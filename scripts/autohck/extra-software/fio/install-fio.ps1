param(
    [Parameter(Mandatory = $true)]
    [string]$PackagePath,

    [Parameter(Mandatory = $true)]
    [string]$MsiName
)

$ErrorActionPreference = 'Stop'

$msiPath = Join-Path $PackagePath $MsiName
if (-not (Test-Path -Path $msiPath -PathType Leaf)) {
    throw "fio MSI installer not found at $msiPath"
}

$logPath = Join-Path $env:TEMP 'fio-install.log'
Write-Output "Installing fio from $msiPath..."

$proc = Start-Process -FilePath 'msiexec.exe' `
    -ArgumentList @('/i', "`"$msiPath`"", '/qn', '/norestart', '/l*v', "`"$logPath`"") `
    -Wait -PassThru

# 0 = success, 3010 = success (reboot required)
if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
    throw "msiexec failed for $msiPath with exit code $($proc.ExitCode) (see $logPath)"
}

$fioExe = 'C:\Program Files\fio\fio.exe'
if (-not (Test-Path -Path $fioExe -PathType Leaf)) {
    throw "fio installation finished (code $($proc.ExitCode)), but $fioExe was not found"
}

Write-Output "Installed fio to $fioExe (exit code $($proc.ExitCode))"
