@echo off
rem Legitimate workload: curl.exe to the runner's loopback listener at irregular intervals (a person clicking around). dev: 25 calls. test: 30 calls.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
if "%GL_VARIANT%"=="test" (set N=30) else (set N=25)
for /L %%i in (1,1,%N%) do (
  curl.exe -s -m 1 "http://%GL_ADDR%:%GL_PORT%/" >nul 2>nul
  set /a K=1+!RANDOM! %% 4
  ping -n !K! 127.0.0.1 >nul
)
exit /b 0
