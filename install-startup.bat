@echo off
cd /d "%~dp0"
rem Lock this folder to you, SYSTEM and Administrators: other users of this PC cannot read the database or swap the exe.
icacls "%~dp0." /inheritance:r /grant:r "%USERNAME%":(OI)(CI)F SYSTEM:(OI)(CI)F Administrators:(OI)(CI)F >nul && echo Folder locked to %USERNAME%.
powershell -NoProfile -Command "$w=New-Object -ComObject WScript.Shell; foreach($p in @([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('Startup'))){ $s=$w.CreateShortcut($p+'\Blitzkrieg.lnk'); $s.TargetPath='%~dp0Blitzkrieg.exe'; $s.IconLocation='%~dp0Blitzkrieg.exe'; $s.WorkingDirectory='%~dp0'; $s.Description='Blitzkrieg ping monitor'; $s.Save() }" && echo Desktop shortcut created. Blitzkrieg will start automatically when you log in.
schtasks /delete /tn Blitzkrieg /f >nul 2>&1
(echo [InternetShortcut]& echo URL=https://%COMPUTERNAME%:8800& echo IconFile=%~dp0Blitzkrieg.exe& echo IconIndex=0) > "Blitzkrieg on %COMPUTERNAME%.url"
echo Made "Blitzkrieg on %COMPUTERNAME%.url": send this file to coworkers, it opens your monitor from their PC.
start "" "%~dp0Blitzkrieg.exe"
pause
