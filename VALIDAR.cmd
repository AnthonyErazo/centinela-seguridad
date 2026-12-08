@echo off
setlocal
cd /d "%~dp0"
py -3 app\test_system.py
if errorlevel 1 goto fin
py -3 app\validate.py
:fin
pause
