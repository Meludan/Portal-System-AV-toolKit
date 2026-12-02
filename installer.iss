; Portal System - AV Toolkit - Windows installer (Inno Setup 6)
; Built by build_exe.bat:  ISCC.exe /DAppVer=2.1.0 installer.iss   (needs Inno Setup 6.3 or newer)
; Per-user install, no admin rights. Re-running a newer Setup updates the existing install in place
; (same AppId -> same folder). Settings in %APPDATA%\PortalSystemAVToolkit are never touched.

#ifndef AppVer
  #define AppVer "0.0.0"
#endif
#define AppName "Portal System - AV Toolkit"
#define AppExe "PortalAVToolkit.exe"

[Setup]
AppId={{8F3C2A51-6B7E-4E0B-9C1D-5A2F7E3B9C40}
AppName={#AppName}
AppVersion={#AppVer}
AppVerName={#AppName} {#AppVer}
AppPublisher=Portal System
; {autopf} = %LOCALAPPDATA%\Programs for a per-user install (same folder the old install.bat used),
; Program Files if "install for all users" is chosen
DefaultDirName={autopf}\Portal System AV Toolkit
UsePreviousAppDir=yes
DisableDirPage=auto
DefaultGroupName=Portal System
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=dist
OutputBaseFilename=Portal_System_AV_Toolkit_Setup_{#AppVer}
SetupIconFile=app.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
VersionInfoVersion={#AppVer}
VersionInfoProductName={#AppName}

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"

[InstallDelete]
; clear the previous build's libraries so nothing stale is left behind
Type: filesandordirs; Name: "{app}\_internal"
; leftovers from the earlier script-based install (install.bat) in the same folder
Type: filesandordirs; Name: "{app}\venv"
Type: files; Name: "{app}\*.py"
Type: files; Name: "{app}\*.pyw"
Type: files; Name: "{app}\*.ps1"
Type: files; Name: "{app}\install.bat"
Type: files; Name: "{app}\run_toolkit.bat"

[Files]
Source: "dist\PortalAVToolkit\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; remove the Apps & features entry the old script-based installer created (avoids two entries)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Uninstall\PortalSystemAVToolkit"; Flags: deletekey
Root: HKCU; Subkey: "Software\PortalSystem\AVToolkit"; Flags: deletekey

[Run]
; normal install: "Launch" checkbox on the last page
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
; silent update started from the app (Help -> Check for updates): start it again afterwards
Filename: "{app}\{#AppExe}"; Flags: nowait; Check: WizardSilent
