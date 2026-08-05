# KeeStart Windows install - installs release and registers with the OS.
#
# Works in two modes:
#   - Bundled-artifact mode: when a prebuilt keestart.exe sits next to this
#     script (the release zip layout), it is installed directly with NO
#     compile step (setup.ps1 + cargo build are skipped).
#   - Source-build mode: otherwise (checked-out repo), runs setup.ps1 then
#     `cargo build --release` and installs the freshly built exe.
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$LogFile = Join-Path $ScriptDir "install.log"

function Log { param($msg) $msg | Tee-Object -FilePath $LogFile -Append }
function Ok { param($msg) Log "[OK] $msg" }
function Warn { param($msg) Log "[WARN] $msg" }
function Step { param($msg) Log "[->] $msg" }

"" | Out-File $LogFile
Log "KeeStart Windows install - $(Get-Date)"

Write-Host "============================================="
Write-Host "  KeeStart - Windows install"
Write-Host "============================================="
Write-Host ""

$InstallDir = "$env:LOCALAPPDATA\Programs\keestart"
$InstallPath = "$InstallDir\keestart.exe"
$SourceExe = $null

# Detect whether a prebuilt exe ships next to this script (release zip
# layout). If so, install it directly - no toolchain, no compile.
$BundledExe = Join-Path $ScriptDir "keestart.exe"
if (Test-Path $BundledExe) {
    Step "Using prebuilt binary from $BundledExe"
    $SourceExe = $BundledExe
} else {
    # Source-build mode.
    Step "No bundled binary found - building from source"

    # Step 1: Run setup if exists
    $setupScript = Join-Path $ScriptDir "setup.ps1"
    if (Test-Path $setupScript) {
        Step "Running setup.ps1 ..."
        & $setupScript
    }

    # Step 2: Build release
    Step "Building release binary ..."
    Push-Location $ProjectDir
    try {
        # Run cargo via cmd so its stderr (progress output) is merged into stdout
        # as plain text. PowerShell 5.1 would otherwise wrap native stderr lines as
        # ErrorRecords and display them as errors. Check the exit code to fail cleanly.
        cmd /c "cargo build --release 2>&1" | Select-Object -Last 5 | ForEach-Object { Log $_ }
        if ($LASTEXITCODE -ne 0) {
            throw "Build failed with exit code $LASTEXITCODE"
        }
        if (-not (Test-Path "target\release\keestart.exe")) {
            throw "Build failed - binary not found"
        }
        Ok "Release binary built"
        $SourceExe = Join-Path $ProjectDir "target\release\keestart.exe"
    }
    finally {
        Pop-Location
    }
}

if ($null -eq $SourceExe) {
    throw "No KeeStart binary available to install"
}

# Step 3: Install
Step "Installing to $InstallDir ..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item $SourceExe $InstallPath -Force
Ok "Installed to $InstallPath"

# Step 4: Add to PATH if not present
$userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
if ($userPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("PATH", "$userPath;$InstallDir", "User")
    Ok "Added to user PATH (restart shell to use 'keestart')"
    $env:PATH = "$env:PATH;$InstallDir"
}

# Step 5: Create a Start Menu shortcut (per-user, no admin required)
Step "Creating Start Menu shortcut ..."
$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\KeeStart"
New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null
$shortcutPath = Join-Path $startMenuDir "KeeStart.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $InstallPath
$shortcut.WorkingDirectory = $InstallDir
$shortcut.Description = "KeeStart - passwordless KeePassXC login"
# The icon is embedded in the exe, so no IconLocation is needed.
$shortcut.Save()
Ok "Start Menu shortcut created at $shortcutPath"

Write-Host ""
Write-Host "============================================="
Write-Host "  Install complete."
Write-Host ""
Write-Host "  Run:    keestart.exe"
Write-Host "  Log:    $LogFile"
Write-Host ""
Write-Host "  To remove: run the bundled uninstall.ps1"
Write-Host "============================================="
Log "Install finished - $(Get-Date)"
