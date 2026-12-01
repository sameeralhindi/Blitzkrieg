@echo off
taskkill /F /IM Blitzkrieg.exe >nul 2>&1
schtasks /delete /tn Blitzkrieg /f >nul 2>&1
powershell -NoProfile -Command "foreach($p in @([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('Startup'))){ Remove-Item ($p+'\Blitzkrieg.lnk') -ErrorAction SilentlyContinue }"
del "%~dp0Blitzkrieg on %COMPUTERNAME%.url" 2>nul
echo Blitzkrieg stopped, shortcuts and auto-start removed. Your data (blitzkrieg.db) is kept.
pause
