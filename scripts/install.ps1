# Kagivault CLI & Agent Windows installer (x86_64).
# Usage:
#   irm https://codeberg.org/sekai-labs/kagivault/raw/branch/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

$RepoSlug = if ($env:KAGIVAULT_REPO) { $env:KAGIVAULT_REPO } else { "sekai-labs/kagivault" }
$Version = if ($env:KAGIVAULT_VERSION) { $env:KAGIVAULT_VERSION } else { "latest" }
$BaseUrl = if ($env:KAGIVAULT_BASE_URL) { $env:KAGIVAULT_BASE_URL } else { "https://github.com/$RepoSlug/releases" }
$InstallDir = if ($env:KAGIVAULT_INSTALL_DIR) { $env:KAGIVAULT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "kagivault\bin" }

$Archive = "kagivault-cli-x86_64-pc-windows-msvc.zip"
if ($Version -eq "latest") {
    $DownloadUrl = "$BaseUrl/latest/download/$Archive"
} else {
    $DownloadUrl = "$BaseUrl/download/$Version/$Archive"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("kagivault-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    Write-Host "Downloading $Archive from $DownloadUrl..."
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $ZipPath

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not ($UserPath -split ";" | Where-Object { $_ -eq $InstallDir })) {
        [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to User PATH."
    }

    Write-Host "Installed kagivault-cli.exe and kagivault-agent.exe to $InstallDir"
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
