@echo off
cd /d "%~dp0"
echo Starting SentinelWall with Administrator privileges...
powershell -NoProfile -Command "Start-Process -FilePath '%~dp0target\release\sentinel-firewall.exe' -Verb RunAs"
timeout /t 2 /nobreak >nul
start http://127.0.0.1:8787
