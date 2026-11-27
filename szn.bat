@echo off
rem SZN Tools launcher - put this folder on PATH and call `szn`.
setlocal
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 "%~dp0szn.py" %*
) else (
  python "%~dp0szn.py" %*
)
