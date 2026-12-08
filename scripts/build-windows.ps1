<#
.SYNOPSIS
    Build CryptoLab on Windows - no Visual Studio required.

.DESCRIPTION
    This script turns the CryptoLab source code into a single program file, dist\CryptoLab.exe.

    How it works (short version for Rust beginners):
      * Rust programs are compiled by "cargo" (Rust's build tool). Cargo and the Rust compiler are
        installed and managed by "rustup".
      * After compiling, a "linker" glues the compiled pieces into one .exe. Rust on Windows comes in
        two flavours ("toolchains") that use different linkers:
          - x86_64-pc-windows-gnu  : ships its OWN linker (MinGW) inside Rust. Nothing else to install.
          - x86_64-pc-windows-msvc : uses Microsoft's linker (link.exe) from the Visual C++ Build Tools,
                                     a separate multi-GB download that Microsoft's license does not let
                                     us bundle.
      * By default this script uses the GNU toolchain, so you do NOT need Visual Studio.
        Pass -Msvc if you specifically want the Microsoft toolchain.

    What the script does, step by step:
      1. Moves to the repository root (the folder above this "scripts" folder).
      2. Makes sure rustup/cargo are installed (downloads the official installer if not).
      3. Makes sure the right Rust toolchain (GNU or MSVC) is installed.
      4. Runs "cargo build --release" with that toolchain.
      5. Copies the finished program to dist\CryptoLab.exe (and starts it if you passed -Run).

    Works in Windows PowerShell 5.1 (built into Windows 10/11) and PowerShell 7 (pwsh).

.PARAMETER Msvc
    Use the Microsoft (MSVC) toolchain instead of GNU. Requires the Visual C++ Build Tools; if they
    are missing the script offers to install them with winget (asks Y/N first).

.PARAMETER Run
    Start CryptoLab after a successful build.

.PARAMETER NoInstall
    Never install anything automatically. If Rust (rustup) is missing, stop with an error instead.

.PARAMETER Yes
    Answer "yes" to the install questions (for example installing the MinGW-w64 tools with winget).

.EXAMPLE
    .\scripts\build-windows.ps1            # GNU toolchain, produces dist\CryptoLab.exe
.EXAMPLE
    .\scripts\build-windows.ps1 -Run       # build, then launch the app
.EXAMPLE
    .\scripts\build-windows.ps1 -Msvc      # use Visual C++ Build Tools instead
#>

[CmdletBinding()]
param(
    [switch]$Msvc,
    [switch]$Run,
    [switch]$NoInstall,
    [switch]$Yes
)

# Stop on the first PowerShell error instead of carrying on in a broken state.
# NOTE: this does NOT catch failures of native programs (cargo, rustup, ...). For those we check
# $LASTEXITCODE after every call - see Invoke-Native below.
$ErrorActionPreference = 'Stop'

# Invoke-WebRequest in Windows PowerShell 5.1 is extremely slow while drawing its progress bar.
$ProgressPreference = 'SilentlyContinue'

# ---------------------------------------------------------------------------------------------
# Small helper functions
# ---------------------------------------------------------------------------------------------

function Write-Step([string]$Message) {
    Write-Host ''
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Info([string]$Message) {
    Write-Host "    $Message"
}

# Print a red error message and exit with a non-zero code (so .bat files / CI can see the failure).
function Stop-WithError([string]$Message, [int]$Code = 1) {
    Write-Host ''
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit $Code
}

# Run a native program (cargo, rustup, ...) and fail clearly if it returns a non-zero exit code.
# We temporarily relax $ErrorActionPreference because Windows PowerShell 5.1 can treat normal
# progress output that tools write to stderr (cargo does this a lot) as a terminating error.
function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )
    Write-Host "    > $FilePath $($Arguments -join ' ')" -ForegroundColor DarkGray
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $FilePath @Arguments
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) {
        Stop-WithError "$FailureMessage (exit code $code)" $code
    }
}

# True if a command (e.g. 'rustup') can be found on PATH.
function Test-Command([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

# The folder where rustup puts cargo.exe / rustup.exe. Usually %USERPROFILE%\.cargo\bin, but users
# can move it by setting the CARGO_HOME environment variable.
function Get-CargoBin {
    if ($env:CARGO_HOME) { return (Join-Path $env:CARGO_HOME 'bin') }
    return (Join-Path $env:USERPROFILE '.cargo\bin')
}

# Make cargo/rustup usable in THIS PowerShell window right after installing them. (The installer
# updates the PATH for new windows only.)
function Update-SessionPath {
    $cargoBin = Get-CargoBin
    if ((Test-Path $cargoBin) -and (($env:Path -split ';') -notcontains $cargoBin)) {
        $env:Path = "$cargoBin;$env:Path"
    }
}

# Ask a yes/no question; returns $true for yes.
function Read-YesNo([string]$Question) {
    while ($true) {
        $answer = Read-Host "$Question [Y/N]"
        if ($answer -match '^(y|yes)$') { return $true }
        if ($answer -match '^(n|no)$') { return $false }
        Write-Host '    Please type Y or N.'
    }
}

# True if Visual Studio / Build Tools with the C++ compiler + linker are installed.
# vswhere.exe is Microsoft's official tool for finding Visual Studio installations.
function Test-MsvcBuildTools {
    if (Test-Command 'cl.exe') { return $true }   # e.g. running inside a "Developer PowerShell"
    if (-not ${env:ProgramFiles(x86)}) { return $false }   # 32-bit Windows: no VS installer folder
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { return $false }
    # Ask vswhere for the newest install that contains the x64 C++ compiler + linker.
    # (No "2>$null" here: in Windows PowerShell 5.1 redirecting a native program's stderr while
    # $ErrorActionPreference is 'Stop' can itself throw.)
    $path = & $vswhere -latest -products '*' `
        -requires 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' `
        -property installationPath
    return [bool]$path
}

# ---------------------------------------------------------------------------------------------
# 1. Go to the repository root, wherever the script was started from
# ---------------------------------------------------------------------------------------------

# Only one build at a time: two windows would fight over cargo's target folder and winget's
# download folder. The named mutex is released automatically when this window closes.
$script:BuildMutex = New-Object System.Threading.Mutex($false, 'Local\CryptoLabWindowsBuild')
if (-not $script:BuildMutex.WaitOne(0)) {
    Stop-WithError 'Another CryptoLab build window is already running. Let it finish (or close it), then try again.'
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $RepoRoot
if (-not (Test-Path (Join-Path $RepoRoot 'Cargo.toml'))) {
    Stop-WithError "Could not find Cargo.toml in $RepoRoot. Keep this script inside the CryptoLab 'scripts' folder."
}

if ($Msvc) {
    $Toolchain = 'stable-x86_64-pc-windows-msvc'
    $HostTriple = 'x86_64-pc-windows-msvc'
} else {
    $Toolchain = 'stable-x86_64-pc-windows-gnu'
    $HostTriple = 'x86_64-pc-windows-gnu'
}

Write-Host 'CryptoLab Windows build' -ForegroundColor Cyan
Write-Info "Repository: $RepoRoot"
Write-Info "Toolchain:  $Toolchain"

# ---------------------------------------------------------------------------------------------
# 2. Make sure rustup (and therefore cargo) is installed
# ---------------------------------------------------------------------------------------------

Write-Step 'Checking for Rust (rustup)'
Update-SessionPath   # picks up an existing install even if this window's PATH is stale

if (Test-Command 'rustup') {
    Write-Info 'rustup is already installed.'
} else {
    if ($NoInstall) {
        Stop-WithError 'rustup was not found and -NoInstall was given. Install Rust from https://rustup.rs and try again.'
    }

    Write-Info 'rustup not found - downloading the official Rust installer (rustup-init.exe).'
    # Older Windows PowerShell defaults to TLS 1.0, which static.rust-lang.org rejects.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    # The GNU build of rustup-init.exe itself runs without Visual Studio. --default-host chooses which
    # flavour of Rust it installs.
    $installerUrl = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-gnu/rustup-init.exe'
    $installer = Join-Path $env:TEMP 'rustup-init.exe'
    try {
        Invoke-WebRequest -Uri $installerUrl -OutFile $installer -UseBasicParsing
    } catch {
        Stop-WithError "Download of $installerUrl failed: $($_.Exception.Message)"
    }

    # -y                : don't ask questions
    # --default-host    : GNU (no Visual Studio) unless -Msvc was given
    # --profile minimal : only rustc + cargo + standard library (smaller, faster download)
    Invoke-Native -FilePath $installer `
        -Arguments @('-y', '--default-host', $HostTriple, '--default-toolchain', 'stable', '--profile', 'minimal') `
        -FailureMessage 'The Rust installer (rustup-init.exe) failed'

    Update-SessionPath
    if (-not (Test-Command 'rustup')) {
        Stop-WithError "Rust was installed but rustup is not on PATH. Close this window, open a new one and run the script again (expected in $(Get-CargoBin))."
    }
    Write-Info 'Rust installed.'
}

# ---------------------------------------------------------------------------------------------
# 3. MSVC only: make sure the Visual C++ Build Tools are present
# ---------------------------------------------------------------------------------------------

if ($Msvc) {
    Write-Step 'Checking for Visual C++ Build Tools (needed for -Msvc)'
    if (Test-MsvcBuildTools) {
        Write-Info 'Visual C++ Build Tools found.'
    } else {
        Write-Host '    The Visual C++ Build Tools (Microsoft linker) were not found.' -ForegroundColor Yellow
        Write-Info 'They are a large (several GB) free download from Microsoft. Microsoft''s license does not'
        Write-Info 'allow us to bundle them, so they must be installed separately.'
        Write-Info 'Tip: run this script WITHOUT -Msvc to use the GNU toolchain, which needs no Visual Studio.'
        if ($NoInstall) {
            Stop-WithError 'Visual C++ Build Tools missing and -NoInstall was given.'
        }
        if (-not (Test-Command 'winget')) {
            Stop-WithError 'winget is not available. Install "Build Tools for Visual Studio" (workload "Desktop development with C++") from https://visualstudio.microsoft.com/visual-cpp-build-tools/ and run again.'
        }
        Write-Info 'Installing requires administrator rights: Windows will show a UAC prompt, and the install'
        Write-Info 'runs silently and can take 10-30 minutes.'
        if (-not (Read-YesNo 'Install Visual Studio 2022 Build Tools (C++ workload) now with winget?')) {
            Stop-WithError 'Visual C++ Build Tools are required for -Msvc. Re-run without -Msvc to use the GNU toolchain.'
        }
        Invoke-Native -FilePath 'winget' `
            -Arguments @('install', '--id', 'Microsoft.VisualStudio.2022.BuildTools', '-e',
                         '--override', '--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended') `
            -FailureMessage 'winget could not install the Visual C++ Build Tools'
        if (-not (Test-MsvcBuildTools)) {
            Stop-WithError 'The Build Tools install finished but the C++ tools were not detected. A reboot may be required; then run this script again.'
        }
        Write-Info 'Visual C++ Build Tools installed.'
    }
}

# ---------------------------------------------------------------------------------------------
# 4. Make sure the chosen toolchain is installed (works even if rustup's default is the other one)
# ---------------------------------------------------------------------------------------------

Write-Step "Installing / updating Rust toolchain $Toolchain"
# Already installed? rustup then just checks for updates. The GNU toolchain includes the
# "rust-mingw" component, which contains the self-contained MinGW linker.
Invoke-Native -FilePath 'rustup' `
    -Arguments @('toolchain', 'install', $Toolchain, '--profile', 'minimal') `
    -FailureMessage "rustup could not install the $Toolchain toolchain"

# ---------------------------------------------------------------------------------------------
# 4b. GNU only: make sure a working MinGW-w64 "dlltool" is available
# ---------------------------------------------------------------------------------------------
# Why: recent Windows API crates (windows-link, used by egui's window/clipboard/GPU libraries) use
# Rust's "raw-dylib" linking. On the GNU toolchain that needs binutils' dlltool.exe AND the
# assembler (as.exe) it runs. Rust's own self-contained copy of dlltool cannot find an assembler,
# so it fails ("error calling dlltool" / "dlltool.exe: CreateProcess"). A standalone MinGW-w64
# toolchain such as WinLibs (https://winlibs.com, GCC + binutils, no installer, no admin rights,
# NOT Visual Studio) fixes it. We only use it during the build.

# Folders where a MinGW-w64 toolchain with dlltool.exe + as.exe is commonly found.
function Find-MinGWBin {
    $cmd = Get-Command 'dlltool.exe' -ErrorAction SilentlyContinue
    if ($cmd -and (Test-Path (Join-Path (Split-Path $cmd.Source) 'as.exe'))) {
        return (Split-Path $cmd.Source)
    }
    $candidates = @()
    if ($env:LOCALAPPDATA) {
        $wingetPkgs = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
        if (Test-Path $wingetPkgs) {
            $candidates += Get-ChildItem -Path $wingetPkgs -Directory -Filter 'BrechtSanders.WinLibs*' -ErrorAction SilentlyContinue |
                ForEach-Object { Join-Path $_.FullName 'mingw64\bin' }
        }
    }
    $candidates += @('C:\msys64\ucrt64\bin', 'C:\msys64\mingw64\bin', 'C:\mingw64\bin', 'C:\winlibs\mingw64\bin')
    foreach ($dir in $candidates) {
        if ((Test-Path (Join-Path $dir 'dlltool.exe')) -and (Test-Path (Join-Path $dir 'as.exe'))) {
            return $dir
        }
    }
    return $null
}

if (-not $Msvc) {
    Write-Step 'Checking for MinGW-w64 binutils (dlltool + as) - needed by the GNU toolchain'
    $mingwBin = Find-MinGWBin
    if (-not $mingwBin) {
        Write-Host '    No working dlltool.exe / as.exe found.' -ForegroundColor Yellow
        Write-Info 'Rust''s GNU toolchain needs them for Windows API crates. The fix is a free, standalone'
        Write-Info 'MinGW-w64 toolchain (WinLibs: GCC + binutils). It installs for your user only, needs no'
        Write-Info 'administrator rights, and is NOT Visual Studio (download about 250 MB).'
        if ($NoInstall) {
            Stop-WithError 'MinGW-w64 tools missing and -NoInstall was given. Install WinLibs from https://winlibs.com (add its mingw64\bin to PATH), or use -Msvc.'
        }
        if (-not (Test-Command 'winget')) {
            Stop-WithError 'winget is not available. Download WinLibs from https://winlibs.com, unzip it to C:\winlibs and run this script again - or use -Msvc.'
        }
        $install = $Yes -or (Read-YesNo 'Install WinLibs MinGW-w64 (BrechtSanders.WinLibs.POSIX.UCRT) with winget now?')
        if (-not $install) {
            Stop-WithError 'The GNU build needs MinGW-w64 binutils. Install WinLibs, or run with -Msvc to use Visual C++ Build Tools instead.'
        }
        $wingetArgs = @('install', '--id', 'BrechtSanders.WinLibs.POSIX.UCRT', '-e',
                        '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity')
        for ($attempt = 1; $attempt -le 2; $attempt++) {
            Write-Host "    > winget $($wingetArgs -join ' ')" -ForegroundColor DarkGray
            $previous = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try { & winget @wingetArgs; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $previous }
            $mingwBin = Find-MinGWBin
            if ($mingwBin) { break }   # installed (possibly even if winget reported a problem)
            if ($attempt -eq 1) {
                # A half-finished download (e.g. from a second window or a virus scan) can block the
                # rename of the downloaded zip: clear winget's temp folder for this package and retry once.
                Write-Host "    winget failed (exit code $code) - clearing its download folder and retrying once..." -ForegroundColor Yellow
                Get-ChildItem -Path (Join-Path $env:TEMP 'WinGet') -Directory -Filter 'BrechtSanders.WinLibs.POSIX.UCRT*' -ErrorAction SilentlyContinue |
                    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 3
            } else {
                Stop-WithError ("winget could not install WinLibs (exit code $code). Make sure no other build window is open and " +
                    'that security software is not blocking %TEMP%\WinGet, then run again - or download WinLibs from ' +
                    'https://winlibs.com, unzip it to C:\winlibs and re-run (it will be found automatically).')
            }
        }
        if (-not $mingwBin) {
            Stop-WithError 'WinLibs was installed but dlltool.exe was not found. Open a new window and run this script again.'
        }
    }
    Write-Info "Using MinGW-w64 tools from $mingwBin"
    # Put it first on PATH for this window only (nothing is changed permanently).
    $env:Path = "$mingwBin;$env:Path"
}

# ---------------------------------------------------------------------------------------------
# 4c. Smart App Control check (read-only)
# ---------------------------------------------------------------------------------------------
# Windows 11 "Smart App Control" (SAC) blocks unsigned programs. A Rust build compiles and runs
# small helper programs (build scripts), which are unsigned, so with SAC ON the build fails with
# "An Application Control policy has blocked this file. (os error 4551)". SAC has no per-app
# exceptions, and turning it off may need a Windows reset to undo - so we never change it.
# We only READ its state: 0 = off, 1 = on, 2 = evaluation mode.
function Get-SmartAppControlState {
    try {
        return (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' `
            -Name 'VerifiedAndReputablePolicyState' -ErrorAction Stop).VerifiedAndReputablePolicyState
    } catch {
        return $null
    }
}

$sacState = Get-SmartAppControlState
if ($sacState -eq 1) {
    Write-Host ''
    Write-Host '    Smart App Control is ON on this PC.' -ForegroundColor Yellow
    Write-Info 'It blocks the unsigned helper programs that Rust compiles and runs during a build, so a'
    Write-Info 'Windows build here would fail with "os error 4551". This script will NOT change that'
    Write-Info 'security setting (it has no per-app exceptions and may need a Windows reset to undo).'
    Write-Info ''
    Write-Info 'Ways forward:'
    Write-Info '  1. Build and run CryptoLab inside WSL (Linux on Windows, the window still shows on your'
    Write-Info '     desktop) - see docs\DEVELOPMENT.md, section "Windows with Smart App Control: use WSL".'
    Write-Info '  2. Build on another machine, or use a code-signed release once one is published.'
    Stop-WithError 'Smart App Control would block this build (see above).'
}

# ---------------------------------------------------------------------------------------------
# 5. Build
# ---------------------------------------------------------------------------------------------

Write-Step 'Building CryptoLab (release mode - the first build takes a few minutes)'
$buildStart = Get-Date
# "cargo +<toolchain>" picks the toolchain for this one command, without changing your default.
Invoke-Native -FilePath 'cargo' `
    -Arguments @("+$Toolchain", 'build', '--release', '-p', 'cryptolab-app') `
    -FailureMessage ('cargo build failed - scroll up for the compiler error. If it says "os error 4551" or ' +
                     '"Application Control policy", Windows is blocking unsigned build helpers: see the FAQ ' +
                     '(Smart App Control) or build inside WSL.')

# ---------------------------------------------------------------------------------------------
# 6. Copy the result to dist\CryptoLab.exe
# ---------------------------------------------------------------------------------------------

Write-Step 'Packaging'
# With "cargo +toolchain build" (no --target) the exe lands in target\release. If someone built
# with "--target x86_64-pc-windows-gnu" it is in target\<triple>\release instead. Take the newest.
$candidates = @(@(
    (Join-Path $RepoRoot 'target\release\cryptolab-app.exe'),
    (Join-Path $RepoRoot "target\$HostTriple\release\cryptolab-app.exe")
) | Where-Object { Test-Path $_ } | ForEach-Object { Get-Item $_ } | Sort-Object LastWriteTime -Descending)

if (-not $candidates) {
    Stop-WithError 'Build reported success but cryptolab-app.exe was not found under target\.'
}
$builtExe = $candidates[0]
if ($builtExe.LastWriteTime -lt $buildStart) {
    Write-Info '(cargo found nothing to rebuild - using the existing binary)'
}

$distDir = Join-Path $RepoRoot 'dist'
$distExe = Join-Path $distDir 'CryptoLab.exe'
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
try {
    Copy-Item -Path $builtExe.FullName -Destination $distExe -Force
} catch {
    Stop-WithError "Could not write $distExe. Is CryptoLab still running? Close it and try again. ($($_.Exception.Message))"
}

Write-Host ''
Write-Host "Done! CryptoLab is ready: $distExe" -ForegroundColor Green
Write-Info 'It is a single self-contained file - copy it anywhere and double-click it.'
Write-Info 'Windows SmartScreen may warn because the file is not code-signed: click "More info" -> "Run anyway".'

# ---------------------------------------------------------------------------------------------
# 7. Optionally launch it
# ---------------------------------------------------------------------------------------------

if ($Run) {
    Write-Step 'Starting CryptoLab'
    Start-Process -FilePath $distExe -WorkingDirectory $distDir
}

exit 0
