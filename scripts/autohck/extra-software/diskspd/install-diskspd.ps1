param(
    [Parameter(Mandatory = $true)]
    [string]$PackagePath,

    [Parameter(Mandatory = $true)]
    [string]$ZipName,

    [string]$InstallDir = 'C:\Tools'
)

$ErrorActionPreference = 'Stop'

$zipPath = Join-Path $PackagePath $ZipName
if (-not (Test-Path -Path $zipPath -PathType Leaf)) {
    throw "DiskSpd archive not found at $zipPath"
}

$extractDir = Join-Path $env:TEMP 'diskspd-extract'
if (Test-Path -Path $extractDir) {
    Remove-Item -Path $extractDir -Recurse -Force
}

Write-Output "Extracting $zipPath to $extractDir..."
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

$candidates = @(
    (Join-Path $extractDir 'amd64\diskspd.exe'),
    (Join-Path $extractDir 'amd64fre\diskspd.exe')
)

$srcExe = $candidates | Where-Object { Test-Path -Path $_ -PathType Leaf } | Select-Object -First 1
if (-not $srcExe) {
    $found = Get-ChildItem -Path $extractDir -Recurse -Filter 'diskspd.exe' |
        Where-Object { $_.DirectoryName -match 'amd64|x64' } |
        Select-Object -First 1
    if ($found) {
        $srcExe = $found.FullName
    }
}

if (-not $srcExe) {
    throw "Could not locate x64/amd64 diskspd.exe inside $zipPath"
}

New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null
$destExe = Join-Path $InstallDir 'diskspd.exe'
Copy-Item -Path $srcExe -Destination $destExe -Force

Remove-Item -Path $extractDir -Recurse -Force -ErrorAction SilentlyContinue

if (-not (Test-Path -Path $destExe -PathType Leaf)) {
    throw "Failed to install diskspd.exe to $destExe"
}

Write-Output "Installed diskspd.exe to $destExe"
