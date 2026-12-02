@echo off
rem ============================================================================
rem  Portal System - AV Toolkit : build PortalAVToolkit.exe and the Setup .exe
rem  Run on a Windows PC with Python 3.10+ (python.org). Double-click, or run from cmd.
rem  Output:  dist\Portal_System_AV_Toolkit_Setup_<version>.exe
rem ============================================================================
setlocal EnableDelayedExpansion
cd /d "%~dp0"

echo.
echo [1/5] Finding Python...
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY ( where python >nul 2>nul && set "PY=python" )
if not defined PY (
  echo ERROR: Python 3.10+ not found. Install it from https://www.python.org/downloads/ and try again.
  goto :fail
)

echo [2/5] Preparing a clean build environment (.buildenv)...
if not exist ".buildenv\Scripts\python.exe" ( %PY% -m venv .buildenv || goto :fail )
set "BPY=%CD%\.buildenv\Scripts\python.exe"
"%BPY%" -m pip install -q --disable-pip-version-check --upgrade pip
"%BPY%" -m pip install -q --disable-pip-version-check pyinstaller -r requirements.txt || goto :fail

"%BPY%" -c "import crestron_core;print(crestron_core.APP_VERSION)" > ".ver.txt" || goto :fail
set /p VER=<".ver.txt"
del ".ver.txt" >nul 2>nul
echo        version !VER!
"%BPY%" build_release.py --version-only || goto :fail

echo [3/5] Building PortalAVToolkit.exe (PyInstaller)...
if exist "build" rmdir /s /q "build"
if exist "dist\PortalAVToolkit" rmdir /s /q "dist\PortalAVToolkit"
"%BPY%" -m PyInstaller --noconfirm --clean --windowed ^
  --name PortalAVToolkit --icon app.ico ^
  --add-data "app.ico;." --add-data "app.png;." --add-data "version.json;." ^
  --hidden-import crestron_toolkit --hidden-import signal_debugger --hidden-import sigfile ^
  --hidden-import ipdiscovery --hidden-import ssh_capture_proxy --hidden-import updater ^
  --collect-submodules paramiko --collect-submodules keyring ^
  portal_toolkit.pyw || goto :fail

echo [4/5] Finding Inno Setup...
set "ISCC="
if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC (
  echo        Inno Setup not found - installing it with winget...
  winget install -e --id JRSoftware.InnoSetup --scope user --accept-package-agreements --accept-source-agreements
  if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
  if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
)
if not defined ISCC (
  echo ERROR: Inno Setup 6 is needed. Install it from https://jrsoftware.org/isdl.php and run this again.
  echo        ^(The program itself is already built in dist\PortalAVToolkit\PortalAVToolkit.exe^)
  goto :fail
)

echo [5/5] Building the installer...
"%ISCC%" /Q /DAppVer=!VER! installer.iss || goto :fail
"%BPY%" build_release.py --out dist --installer "Portal_System_AV_Toolkit_Setup_!VER!.exe" --notes "" >nul

echo.
echo  Done:  dist\Portal_System_AV_Toolkit_Setup_!VER!.exe
echo  For in-app updates, put that .exe and dist\version.json in your update source folder.
echo.
pause
exit /b 0

:fail
echo.
echo  Build failed - see the messages above.
pause
exit /b 1
