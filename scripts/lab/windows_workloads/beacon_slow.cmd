@echo off
rem Harmless simulation: a timer-driven call to ONE non-loopback address, this PC's own LAN address (the traffic never leaves the PC), 6 calls.
rem dev: 4 to 6 s apart. test: 7 to 9 s apart. ping is only the sleep.
setlocal EnableDelayedExpansion
if not exist "%GL_WORK%\.glmarker" exit /b 2
if "%GL_VARIANT%"=="test" (set BASEWAIT=7) else (set BASEWAIT=4)
for /L %%i in (1,1,6) do (
  curl.exe -s -m 1 "http://%GL_ADDR%:%GL_PORT%/" >nul 2>nul
  set /a J=!RANDOM! %% 3
  set /a K=BASEWAIT+J
  ping -n !K! 127.0.0.1 >nul
)
exit /b 0
