@echo off
setlocal
set "BRAVE_EXE=%~dp0brave.exe"
if not exist "%BRAVE_EXE%" (
  echo Could not find brave.exe next to this script: "%BRAVE_EXE%" 1>&2
  exit /b 1
)
if not defined LOCALAPPDATA (
  echo LOCALAPPDATA is not set; refusing to fall back to a default profile. 1>&2
  exit /b 1
)
rem Separate persistent profile, never Brave Nightly's default user-data-dir.
set "USER_DATA_DIR=%LOCALAPPDATA%\BraveContainers-Nightly\User Data"
if not exist "%USER_DATA_DIR%" (
  mkdir "%USER_DATA_DIR%"
  if errorlevel 1 (
    echo Failed to create separate profile directory: "%USER_DATA_DIR%" 1>&2
    exit /b 1
  )
)
start "" "%BRAVE_EXE%" --user-data-dir="%USER_DATA_DIR%" --no-first-run --no-default-browser-check --restore-last-session --disable-features=BraveCleanupSessionCookiesOnSessionRestore %*
endlocal
