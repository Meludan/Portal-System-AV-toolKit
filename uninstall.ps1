# Portal System - AV Toolkit : uninstall (per user)
# Removes the app folder, shortcuts and Apps & features entry.
# Your settings, templates and change log in %APPDATA%\PortalSystemAVToolkit are kept unless -Purge.

param([switch]$Quiet, [switch]$Purge)

$AppName   = "Portal System - AV Toolkit"
$RegKey    = "HKCU:\Software\PortalSystem\AVToolkit"
$UninstKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PortalSystemAVToolkit"
$Dest      = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not $Quiet) {
    Add-Type -AssemblyName System.Windows.Forms
    $r = [System.Windows.Forms.MessageBox]::Show("Remove $AppName from this PC?`n`nYour settings and logs are kept.",
                                                 "Uninstall", "YesNo", "Question")
    if ($r -ne "Yes") { exit 0 }
}

Get-Process pythonw, python -ErrorAction SilentlyContinue | Where-Object {
    $_.Path -and $_.Path.StartsWith($Dest, [StringComparison]::OrdinalIgnoreCase)
} | Stop-Process -Force -ErrorAction SilentlyContinue

foreach ($lnk in @((Join-Path ([Environment]::GetFolderPath("Programs")) "$AppName.lnk"),
                   (Join-Path ([Environment]::GetFolderPath("Desktop")) "$AppName.lnk"))) {
    if (Test-Path $lnk) { Remove-Item $lnk -Force }
}
Remove-Item -Path $UninstKey -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path $RegKey -Recurse -Force -ErrorAction SilentlyContinue
if ($Purge) { Remove-Item -Path (Join-Path $env:APPDATA "PortalSystemAVToolkit") -Recurse -Force -ErrorAction SilentlyContinue }

# this script lives in the folder being removed, so delete it from a separate process
Start-Process -FilePath "cmd.exe" -WindowStyle Hidden -ArgumentList "/c timeout /t 2 /nobreak >nul & rmdir /s /q `"$Dest`""
if (-not $Quiet) { [System.Windows.Forms.MessageBox]::Show("$AppName was removed.", "Uninstall") | Out-Null }
