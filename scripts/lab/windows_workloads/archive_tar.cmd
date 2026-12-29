@echo off
rem Legitimate workload: tar.exe creates and extracts an archive of text-like files, then the folder is deleted. dev: .tar, 40 files. test: .zip, 70 files.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
set D=%GL_WORK%\a1
rd /s /q "%D%" 2>nul
md "%D%\in"
if "%GL_VARIANT%"=="test" (set N=70& set A=o.zip) else (set N=40& set A=o.tar)
for /L %%i in (1,1,%N%) do copy /y "%GL_POOL%" "%D%\in\t%%i.txt" >nul
if "%GL_VARIANT%"=="test" (tar.exe -a -cf "%D%\!A!" -C "%D%" in) else (tar.exe -cf "%D%\!A!" -C "%D%" in)
md "%D%\out"
tar.exe -xf "%D%\!A!" -C "%D%\out"
rd /s /q "%D%" 2>nul
exit /b 0
