@echo off
cd /d "%~dp0"
set PY=py
where py >nul 2>nul || set PY=python
%PY% -m pip install --upgrade pyinstaller || goto failed
%PY% -m PyInstaller --noconfirm --clean --onefile --windowed --icon "%~dp0icon.ico" --name XBE_Converter --distpath . xbe_converter.py || goto failed
echo.
echo Done. XBE_Converter.exe is in this folder.
pause
exit /b 0
:failed
echo.
echo The build failed. Take a screenshot of this window.
pause
exit /b 1
