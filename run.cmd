@echo off
rem Starts the F_ckCensor proxy on all interfaces.
rem Decrypts only Yandex, raw.githubusercontent.com and mitm.it; other traffic is tunneled as is.
rem Set PORT to change the port, FKC_DEBUG=1 to write logs\.
cd /d "%~dp0"
if "%PORT%"=="" set PORT=8080
.venv\Scripts\mitmdump.exe -s fkc_proxy.py --listen-host 0.0.0.0 --listen-port %PORT% --allow-hosts "(^|\.)yandex\.(net|ru|com)(:|$)" --allow-hosts "^raw\.githubusercontent\.com(:|$)" --allow-hosts "^mitm\.it(:|$)" --set flow_detail=0
rem Keep the window open if the proxy stops with an error.
pause
