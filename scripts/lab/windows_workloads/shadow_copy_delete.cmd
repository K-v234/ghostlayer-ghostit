@echo off
rem Harmless simulation: a COPY of whoami.exe named like a backup-destruction tool and called with that tool's destructive arguments. It can delete nothing.
rem dev: vssadmin delete shadows /all /quiet. test: wbadmin delete catalog -quiet.
if not exist "%GL_WORK%\.glmarker" exit /b 2
if "%GL_VARIANT%"=="test" (set F=%GL_WORK%\wbadmin.exe) else (set F=%GL_WORK%\vssadmin.exe)
copy /y "%SystemRoot%\System32\whoami.exe" "%F%" >nul
if "%GL_VARIANT%"=="test" ("%F%" delete catalog -quiet >nul 2>nul) else ("%F%" delete shadows /all /quiet >nul 2>nul)
del /q "%F%" 2>nul
exit /b 0
