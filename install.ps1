# Portal System - AV Toolkit : install or update (per user, no admin rights needed)
#
# First run   : installs to %LOCALAPPDATA%\Programs\Portal System AV Toolkit (or -InstallDir),
#               creates a private Python environment, Start menu + Desktop shortcuts and an
#               "Apps & features" entry with an uninstaller.
# Later runs  : finds the existing install (wherever it is) and updates its files in place.
#               Settings, templates and logs (in %APPDATA%\PortalSystemAVToolkit) are kept.

param(
    [string]$InstallDir = "",
    [switch]$Quiet,
    [switch]$NoLaunch
)

$ErrorActionPreference = "Stop"
$AppName   = "Portal System - AV Toolkit"
$RegKey    = "HKCU:\Software\PortalSystem\AVToolkit"
$UninstKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PortalSystemAVToolkit"
$Src       = Split-Path -Parent $MyInvocation.MyCommand.Path
$FileTypes = @(".py", ".pyw", ".md", ".txt", ".json", ".ico", ".png", ".bat", ".ps1")

function Say($msg)  { if (-not $Quiet) { Write-Host $msg } }
function Fail($msg) { Write-Host ""; Write-Host "ERROR: $msg" -ForegroundColor Red; exit 1 }

# ---- version of this package --------------------------------------------------
$verFile = Join-Path $Src "version.json"
if (-not (Test-Path $verFile)) { Fail "version.json not found next to install.ps1 - run this from the unzipped package." }
$NewVersion = (Get-Content $verFile -Raw | ConvertFrom-Json).version

# ---- where is it / where should it go? -------------------------------------------
$existing = $null
if (Test-Path $RegKey) {
    $existing = (Get-ItemProperty -Path $RegKey -ErrorAction SilentlyContinue).InstallDir
    if ($existing -and -not (Test-Path (Join-Path $existing "crestron_toolkit.py"))) { $existing = $null }
}
if ($InstallDir)      { $Dest = $InstallDir }
elseif ($existing)    { $Dest = $existing }
else                  { $Dest = Join-Path $env:LOCALAPPDATA "Programs\Portal System AV Toolkit" }
$Upgrade = Test-Path (Join-Path $Dest "crestron_toolkit.py")
$OldVersion = ""
if ($Upgrade) {
    try { $OldVersion = (Get-Content (Join-Path $Dest "version.json") -Raw | ConvertFrom-Json).version } catch { $OldVersion = "?" }
}

Say ""
Say "  $AppName $NewVersion"
if ($Upgrade) { Say "  Updating the install in: $Dest  ($OldVersion -> $NewVersion)" }
else          { Say "  Installing to: $Dest" }
Say ""

# ---- Python 3.10+ --------------------------------------------------------------------
function Find-Python {
    $candidates = @(@("py", "-3"), @("python"), @("python3"))
    foreach ($c in $candidates) {
        try {
            $exe = $c[0]; $args0 = @(); if ($c.Count -gt 1) { $args0 = $c[1..($c.Count - 1)] }
            $out = & $exe @args0 -c "import sys; print('%d.%d|%s' % (sys.version_info[0], sys.version_info[1], sys.executable))" 2>$null
            if ($LASTEXITCODE -eq 0 -and $out -match '^(\d+)\.(\d+)\|(.+)$') {
                if ([int]$Matches[1] -eq 3 -and [int]$Matches[2] -ge 10) { return $Matches[3].Trim() }
            }
        } catch { }
    }
    return $null
}

$venvPy  = Join-Path $Dest "venv\Scripts\python.exe"
$venvPyw = Join-Path $Dest "venv\Scripts\pythonw.exe"
if (-not (Test-Path $venvPy)) {
    $sysPy = Find-Python
    if (-not $sysPy) {
        Fail "Python 3.10 or newer wasn't found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run install.bat again."
    }
    Say "  Using Python: $sysPy"
}

# ---- copy the app files ------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$srcFull  = (Resolve-Path $Src).Path.TrimEnd("\")
$destFull = (Resolve-Path $Dest).Path.TrimEnd("\")
if ($srcFull -ne $destFull) {
    if ($Upgrade) {
        $backup = Join-Path $Dest ("_backup\" + $OldVersion + "_" + (Get-Date -Format "yyyyMMdd_HHmmss"))
        New-Item -ItemType Directory -Force -Path $backup | Out-Null
    }
    $n = 0
    Get-ChildItem -Path $Src -File | Where-Object { $FileTypes -contains $_.Extension.ToLower() } | ForEach-Object {
        $target = Join-Path $Dest $_.Name
        if ($Upgrade -and (Test-Path $target)) { Copy-Item $target -Destination $backup -Force }
        Copy-Item $_.FullName -Destination $target -Force
        $n++
    }
    Say "  Copied $n files."
}

# ---- private Python environment + libraries ---------------------------------------------
if (-not (Test-Path $venvPy)) {
    Say "  Creating the app's Python environment..."
    & $sysPy -m venv (Join-Path $Dest "venv")
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $venvPy)) { Fail "Couldn't create the Python environment in $Dest\venv" }
}
Say "  Installing libraries (SSH, keychain, network adapters)..."
& $venvPy -m pip install --disable-pip-version-check -q -r (Join-Path $Dest "requirements.txt")
if ($LASTEXITCODE -ne 0) {
    Write-Host "  WARNING: some libraries didn't install (no internet?). The app still runs; SSH needs paramiko." -ForegroundColor Yellow
}

# ---- shortcuts ------------------------------------------------------------------------------
$icon = Join-Path $Dest "app.ico"
$launcher = Join-Path $Dest "portal_toolkit.pyw"
$shell = New-Object -ComObject WScript.Shell
function Make-Shortcut($path) {
    $lnk = $shell.CreateShortcut($path)
    $lnk.TargetPath = $venvPyw
    $lnk.Arguments = '"' + $launcher + '"'
    $lnk.WorkingDirectory = $Dest
    $lnk.IconLocation = "$icon,0"
    $lnk.Description = $AppName
    $lnk.Save()
}
$startMenu = Join-Path ([Environment]::GetFolderPath("Programs")) "$AppName.lnk"
$desktop   = Join-Path ([Environment]::GetFolderPath("Desktop")) "$AppName.lnk"
Make-Shortcut $startMenu
if (-not $Upgrade -or (Test-Path $desktop)) { Make-Shortcut $desktop }

# ---- remember where it is + Apps & features entry -----------------------------------------
New-Item -Path $RegKey -Force | Out-Null
Set-ItemProperty -Path $RegKey -Name "InstallDir" -Value $Dest
Set-ItemProperty -Path $RegKey -Name "Version" -Value $NewVersion
New-Item -Path $UninstKey -Force | Out-Null
$uninst = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $Dest "uninstall.ps1") + '"'
$props = @{
    "DisplayName" = $AppName; "DisplayVersion" = $NewVersion; "Publisher" = "Portal System";
    "InstallLocation" = $Dest; "DisplayIcon" = $icon; "UninstallString" = $uninst;
    "QuietUninstallString" = $uninst + " -Quiet"
}
foreach ($k in $props.Keys) { Set-ItemProperty -Path $UninstKey -Name $k -Value $props[$k] }
Set-ItemProperty -Path $UninstKey -Name "NoModify" -Value 1 -Type DWord
Set-ItemProperty -Path $UninstKey -Name "NoRepair" -Value 1 -Type DWord

Say ""
if ($Upgrade) { Say "  Done - updated to $NewVersion." } else { Say "  Done - installed $NewVersion. Start it from the Start menu or Desktop." }
if (-not $NoLaunch) { Start-Process -FilePath $venvPyw -ArgumentList ('"' + $launcher + '"') -WorkingDirectory $Dest }
