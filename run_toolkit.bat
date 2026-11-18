@echo off
rem Run without installing (uses the Python on your PATH). To install, use install.bat instead.
cd /d "%~dp0"
python -m pip install -q -r requirements.txt
start "" pythonw portal_toolkit.pyw
