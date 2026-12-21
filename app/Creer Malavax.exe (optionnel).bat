@echo off
cd /d "%~dp0"
echo Creation de Malavax.exe (quelques minutes)...
python -m pip install --upgrade --quiet pyinstaller yara-python
python -m PyInstaller --onefile --noconsole --hidden-import yara --icon assets\malavax.ico --name Malavax Malavax.pyw
copy /y dist\Malavax.exe . >nul
rmdir /s /q build dist >nul 2>nul
del Malavax.spec >nul 2>nul
echo.
echo Termine : Malavax.exe est pret. Laissez-le dans ce dossier, a cote des dossiers "regles" et "assets".
pause
