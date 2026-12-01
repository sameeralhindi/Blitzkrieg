@echo off
cd /d "%~dp0"
python -c "import sys" >nul 2>nul || (echo Python 3 is not installed. Get it from https://www.python.org/downloads/ and tick "Add python.exe to PATH". & pause & exit /b 1)
start "" /min cmd /c "timeout /t 2 >nul & start "" http://localhost:8800"
python server.py 8800
pause
