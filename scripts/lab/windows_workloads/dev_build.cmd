@echo off
rem Legitimate workload: a batch "build": for each source file a few short tool starts (findstr, attrib, where), an object file copied and renamed.
rem dev: 30 sources. test: 60 sources.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
set D=%GL_WORK%\c1
rd /s /q "%D%" 2>nul
md "%D%"
if "%GL_VARIANT%"=="test" (set N=60) else (set N=30)
for /L %%i in (1,1,%N%) do (
  echo f%%i>"%D%\s%%i.c"
  findstr /c:"f" "%D%\s%%i.c" >nul
  copy /y "%D%\s%%i.c" "%D%\s%%i.obj" >nul
  ren "%D%\s%%i.obj" "s%%i.o"
  if "%GL_VARIANT%"=="test" (where cmd.exe >nul 2>nul) else (attrib +r "%D%\s%%i.o")
)
rd /s /q "%D%" 2>nul
exit /b 0
