# KeeStart Windows install — builds release and installs to user Programs
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$LogFile = Join-Path $ScriptDir "install.log"

function Log  { param($msg) $msg | Tee-Object -FilePath $LogFile -Append }
function Ok   { param($msg) Log "✓ $msg" }
function Warn { param($msg) Log "⚠ $msg" }
function Step { param($msg) Log "→ $msg" }

"" | Out-File $LogFile
Log "KeeStart Windows install — $(Get-Date)"

Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
Write-Host "  KeeStart — Windows install"
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
Write-Host ""

$InstallDir = "$env:LOCALAPPDATA\Programs\keestart"
$InstallPath = "$InstallDir\keestart.exe"

# Step 1: Run setup if exists
$setupScript = Join-Path $ScriptDir "setup.ps1"
if (Test-Path $setupScript) {
    Step "Running setup.ps1 …"
    & $setupScript
}

# Step 2: Build release
Step "Building release binary …"
Push-Location $ProjectDir
try {
    cargo build --release 2>&1 | Select-Object -Last 5 | ForEach-Object { Log $_ }
    if (-not (Test-Path "target\release\keestart.exe")) {
        throw "Build failed — binary not found"
    }
    Ok "Release binary built"
} finally {
    Pop-Location
}

# Step 3: Install
Step "Installing to $InstallDir …"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item "$ProjectDir\target\release\keestart.exe" $InstallPath -Force
Ok "Installed to $InstallPath"

# Step 4: Add to PATH if not present
$userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
if ($userPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("PATH", "$userPath;$InstallDir", "User")
    Ok "Added to user PATH (restart shell to use 'keestart')"
    $env:PATH = "$env:PATH;$InstallDir"
}

Write-Host ""
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
Write-Host "  Install complete."
Write-Host ""
Write-Host "  Run:    keestart.exe"
Write-Host "  Log:    $LogFile"
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
Log "Install finished — $(Get-Date)"
