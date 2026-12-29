@echo off
rem Harmless simulation: regular calls to one loopback listener that the runner owns (nothing leaves this PC). curl.exe does the connecting.
rem dev: 6 calls about 2 s apart. test: 8 calls about 3 s apart.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
if "%GL_VARIANT%"=="test" (set N=8& set GAP=3) else (set N=6& set GAP=2)
for /L %%i in (1,1,%N%) do (
  curl.exe -s -m 1 "http://%GL_ADDR%:%GL_PORT%/" >nul 2>nul
  ping -n !GAP! 127.0.0.1 >nul
)
exit /b 0
