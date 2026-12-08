@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if not errorlevel 1 (
  py -3 app\server.py
  pause
  exit /b
)
where python >nul 2>nul
if not errorlevel 1 (
  python app\server.py
  pause
  exit /b
)
echo Se necesita Python 3.10 o posterior instalado en este equipo.
echo Instalar desde https://www.python.org/downloads/ y volver a abrir INICIAR.cmd.
pause
