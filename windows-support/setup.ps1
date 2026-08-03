# KeeStart Windows setup script
# Checks Rust toolchain, KeePassXC, and Windows Hello availability

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LogFile = Join-Path $ScriptDir "setup.log"

function Log { param($msg) $msg | Tee-Object -FilePath $LogFile -Append }
function Ok { param($msg) Log "[OK] $msg" }
function Warn { param($msg) Log "[WARN] $msg" }
function Step { param($msg) Log "[->] $msg" }
function Err { param($msg) Log "ERROR: $msg"; throw $msg }

# Start fresh log
"" | Out-File $LogFile
Log "KeeStart Windows setup - $(Get-Date)"

Write-Host "============================================="
Write-Host "  KeeStart - Windows setup"
Write-Host "============================================="
Write-Host ""

# ------------------------------------------------------------------
# 1. Rust toolchain
# ------------------------------------------------------------------
Step "Checking Rust toolchain ..."
$rustup = Get-Command rustup -ErrorAction SilentlyContinue
$rustc = Get-Command rustc -ErrorAction SilentlyContinue

if ($rustup) {
    Ok "rustup found - $(rustup --version)"
}
elseif ($rustc) {
    Ok "rustc found (system install) - $(rustc --version)"
}
else {
    Step "Installing Rust via rustup ..."
    Invoke-WebRequest -Uri "https://win.rustup.rs" -OutFile "$env:TEMP\rustup-init.exe"
    & "$env:TEMP\rustup-init.exe" -y
    $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
    Ok "Rust installed - $(rustc --version)"
}

# ------------------------------------------------------------------
# 2. KeePassXC detection
# ------------------------------------------------------------------
Step "Checking KeePassXC ..."
$kxFound = $false
$kxPaths = @(
    "${env:ProgramFiles}\KeePassXC\keepassxc.exe",
    "${env:ProgramFiles(x86)}\KeePassXC\keepassxc.exe",
    "${env:LOCALAPPDATA}\KeePassXC\keepassxc.exe"
)
foreach ($path in $kxPaths) {
    if (Test-Path $path) {
        Ok "KeePassXC found: $path"
        $kxFound = $true
        break
    }
}
if (-not $kxFound) {
    Warn "KeePassXC not found in known locations."
    Warn "Install from https://keepassxc.org"
}

# ------------------------------------------------------------------
# 3. Windows Hello availability
# ------------------------------------------------------------------
Step "Checking Windows Hello ..."
try {
    # The per-user NGC (Next Generation Credentials) store is created when
    # the current user enrolls Windows Hello (PIN or biometric). This is the
    # reliable per-user indicator of actual enrollment (unlike WinBio
    # hardware registration or PassportForWork enterprise policy keys).
    $helloAvailable = Test-Path "HKCU:\Software\Microsoft\NGC"

    # Fallback: Windows Hello biometric hardware/drivers are registered.
    if (-not $helloAvailable) {
        $winBio = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WinBio" -Name "CredentialProviders" -ErrorAction SilentlyContinue
        if ($winBio) {
            $helloAvailable = $true
        }
    }

    if ($helloAvailable) {
        Ok "Windows Hello appears available"
    }
    else {
        Warn "Windows Hello may not be configured."
        Warn "Go to Settings -> Accounts -> Sign-in options -> Set up a PIN or biometric."
    }
}
catch {
    Warn "Could not verify Windows Hello status."
}

# ------------------------------------------------------------------
# 4. Build tools (Visual Studio Build Tools)
# ------------------------------------------------------------------
Step "Checking build tools ..."
if (Get-Command "cl.exe" -ErrorAction SilentlyContinue) {
    Ok "MSVC build tools found"
}
else {
    $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vsWhere) {
        Ok "Visual Studio found"
    }
    else {
        Warn "Visual Studio Build Tools not found."
        Warn "Install from https://visualstudio.microsoft.com/downloads/"
        Warn "Select 'Desktop development with C++' workload."
    }
}

Write-Host ""
Write-Host "============================================="
Write-Host "  Setup complete."
Write-Host ""
Write-Host "  cargo build --release - compile optimized binary"
Write-Host "  .\target\release\keestart.exe - run the app"
Write-Host "  Log: $LogFile"
Write-Host "============================================="
Log "Setup finished - $(Get-Date)"
