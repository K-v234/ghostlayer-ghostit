@echo off
rem Legitimate workload: a monitoring agent's health check. 6 calls to this PC's own LAN address at a FIXED interval (no jitter), a plain GET.
rem dev: every 5 s, path /health. test: every 8 s, path /status. ping is only the sleep.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
set WAIT=5
set P=health
if "%GL_VARIANT%"=="test" set WAIT=8
if "%GL_VARIANT%"=="test" set P=status
set /a K=WAIT+1
for /L %%i in (1,1,6) do (
  curl.exe -s -m 1 -H "User-Agent: svc-monitor/2.1" "http://%GL_ADDR%:%GL_PORT%/%P%" >nul 2>nul
  ping -n !K! 127.0.0.1 >nul
)
exit /b 0
