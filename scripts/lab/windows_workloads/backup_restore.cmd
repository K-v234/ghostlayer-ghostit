@echo off
rem Legitimate workload: mirror a folder to a backup folder, rename a few backup files to .bak, delete the originals, restore them, delete both folders.
rem dev: robocopy, 30 files. test: xcopy, 50 files.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
set D=%GL_WORK%\b1
rd /s /q "%D%" 2>nul
md "%D%\src"
if "%GL_VARIANT%"=="test" (set N=50) else (set N=30)
for /L %%i in (1,1,%N%) do copy /y "%GL_POOL%" "%D%\src\f%%i.dat" >nul
if "%GL_VARIANT%"=="test" (xcopy "%D%\src" "%D%\bak" /e /i /y /q >nul) else (robocopy "%D%\src" "%D%\bak" /MIR /NJH /NJS /NP /NFL /NDL >nul)
for /L %%i in (1,1,10) do ren "%D%\bak\f%%i.dat" "f%%i.dat.bak"
del /q "%D%\src\*" 2>nul
if "%GL_VARIANT%"=="test" (xcopy "%D%\bak" "%D%\src" /e /i /y /q >nul) else (robocopy "%D%\bak" "%D%\src" /E /NJH /NJS /NP /NFL /NDL >nul)
rd /s /q "%D%" 2>nul
exit /b 0
