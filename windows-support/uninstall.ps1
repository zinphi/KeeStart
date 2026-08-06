# KeeStart Windows uninstall - removes binary, desktop integration, working directory
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogFile = Join-Path $ScriptDir "uninstall.log"

function Log { param($msg) $msg | Tee-Object -FilePath $LogFile -Append }
function Ok { param($msg) Log "[OK] $msg" }
function Warn { param($msg) Log "[WARN] $msg" }
function Step { param($msg) Log "[->] $msg" }

"" | Out-File $LogFile
Log "KeeStart Windows uninstall - $(Get-Date)"

Write-Host "============================================="
Write-Host "  KeeStart - Windows uninstall"
Write-Host "============================================="
Write-Host ""

$InstallDir = "$env:LOCALAPPDATA\Programs\keestart"
$InstallPath = "$InstallDir\keestart.exe"
$WorkDir = "$env:LOCALAPPDATA\KeeStart"

# Step 0: Run keestart.exe --uninstall BEFORE removing the binary so it can
# delete the Windows Hello credential, the private store, and the autostart
# registry entry. Best-effort — if the exe is already gone or fails, the file
# cleanup below still runs.
Step "Running keestart.exe --uninstall (Windows Hello key + private store + autostart reset) ..."
if (Test-Path $InstallPath) {
    & $InstallPath --uninstall
    if ($LASTEXITCODE -ne 0) {
        Warn "keestart.exe --uninstall reported errors (continuing)"
    }
}
else {
    Warn "Installed exe not found - skipping hardware key reset (leftover Windows Hello credential may remain)"
}

# Step 1: Remove Start Menu shortcut
Step "Removing Start Menu shortcut ..."
$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\KeeStart"
$shortcutPath = Join-Path $startMenuDir "KeeStart.lnk"
if (Test-Path $shortcutPath) {
    Remove-Item $shortcutPath -Force
    Ok "Start Menu shortcut removed"
}
else {
    Ok "No Start Menu shortcut found"
}
if (Test-Path $startMenuDir) {
    Remove-Item $startMenuDir -Force -ErrorAction SilentlyContinue
}

# Step 2: Remove from PATH
$userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
if ($userPath -like "*$InstallDir*") {
    $newPath = ($userPath -split ";" | Where-Object { $_ -ne $InstallDir }) -join ";"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "User")
    Ok "Removed from user PATH"
}

# Step 3: Remove installed binary
if (Test-Path $InstallPath) {
    Remove-Item $InstallPath -Force
    Ok "Binary removed from $InstallPath"
}
else {
    Ok "Binary not found at $InstallPath"
}
if (Test-Path $InstallDir) {
    Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Step 4: Remove working directory (already emptied by keestart --uninstall)
if (Test-Path $WorkDir) {
    Remove-Item $WorkDir -Recurse -Force
    Ok "Working directory removed"
}
else {
    Ok "No working directory found"
}

Write-Host ""
Write-Host "============================================="
Write-Host "  Uninstall complete."
Write-Host "  Log: $LogFile"
Write-Host ""
Write-Host "  Your KeePassXC database files are NOT affected."
Write-Host "============================================="
Log "Uninstall finished - $(Get-Date)"
