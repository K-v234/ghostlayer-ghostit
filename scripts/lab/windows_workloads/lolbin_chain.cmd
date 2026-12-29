@echo off
rem Harmless simulation: one interpreter starting further interpreters and a built-in hashing tool (certutil -hashfile on a random pool file).
rem dev: cmd > cmd > certutil, then cmd > whoami. test: cmd > cmd > cmd > certutil (MD5), then cmd > hostname.
if not exist "%GL_WORK%\.glmarker" exit /b 2
if "%GL_VARIANT%"=="test" goto test
cmd /d /c cmd /d /c certutil.exe -hashfile %GL_POOL% SHA256 >nul
cmd /d /c whoami >nul
exit /b 0
:test
cmd /d /c cmd /d /c cmd /d /c certutil.exe -hashfile %GL_POOL% MD5 >nul
cmd /d /c hostname >nul
exit /b 0
