@echo off
rem One-time setup on Windows: Python packages and a firewall rule for the phone.
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python is not installed. Install Python 3.10+ from https://www.python.org/downloads/
  echo and tick "Add python.exe to PATH" in the installer, then run setup.cmd again.
  pause
  exit /b 1
)
echo [1/2] Installing packages, this takes a minute...
python -m venv .venv || goto failed
.venv\Scripts\python -m pip install --disable-pip-version-check -q -r requirements.txt || goto failed
echo [2/2] Allowing the phone to connect to port 8080 (needs administrator rights)...
netsh advfirewall firewall show rule name="F_ckCensor proxy 8080" >nul 2>nul
if errorlevel 1 (
  netsh advfirewall firewall add rule name="F_ckCensor proxy 8080" dir=in action=allow protocol=TCP localport=8080 remoteip=localsubnet >nul 2>nul
  if errorlevel 1 (
    echo Could not add the firewall rule. Right-click setup.cmd and choose "Run as administrator".
    pause
    exit /b 1
  )
)
echo Done. Now start run.cmd
pause
exit /b 0
:failed
echo Setup failed, see the messages above.
pause
exit /b 1
