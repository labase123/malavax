@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python n'est pas installe sur ce PC. Installation en cours...
  winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements
  echo.
  echo Installation terminee. Double-cliquez a nouveau sur "Lancer Malavax".
  pause
  exit /b
)
python -c "import yara" >nul 2>nul
if errorlevel 1 (
  echo Premiere utilisation : installation du moteur de detection YARA...
  python -m pip install --user --quiet yara-python
)
start "" pythonw "Malavax.pyw"
