@echo off
rem Harmless simulation: copies a random-content pool file to N marker documents in the lab folder, renames each to a new extension, then deletes them. cmd.exe only.
rem Needs the environment set by capture_windows.ps1: GL_WORK (lab folder), GL_POOL (random bytes), GL_VARIANT (dev|test).
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
if "%GL_VARIANT%"=="test" (set N=60& set BASE=report_& set EXT=.xlsx& set NEW=.id-7F3A.enc) else (set N=40& set BASE=doc& set EXT=.docx& set NEW=.locked)
for /L %%i in (1,1,%N%) do (
  copy /y "%GL_POOL%" "%GL_WORK%\!BASE!%%i!EXT!" >nul
  ren "%GL_WORK%\!BASE!%%i!EXT!" "!BASE!%%i!EXT!!NEW!"
)
del /q "%GL_WORK%\!BASE!*" 2>nul
exit /b 0
