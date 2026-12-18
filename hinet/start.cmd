@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

rem HiNetManager Portable One-Click Launcher (start.cmd)
rem 优先使用目录内 bin\node.exe -> 系统 node -> 纯离线降级 (rescue.cmd --restore + HiNetDesktop.exe)

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "BIN_DIR=%SCRIPT_DIR%\bin"
set "CTL_SCRIPT=%SCRIPT_DIR%\hinet\hinet-ctl.mjs"
set "RESCUE_CMD=%SCRIPT_DIR%\rescue.cmd"
set "DESKTOP_EXE=%BIN_DIR%\HiNetDesktop.exe"

set "NODE_EXE="
if exist "%BIN_DIR%\node.exe" (
  set "NODE_EXE=%BIN_DIR%\node.exe"
) else (
  for /f "delims=" %%N in ('where node.exe 2^>nul') do (
    if not defined NODE_EXE set "NODE_EXE=%%N"
  )
)

if defined NODE_EXE if exist "%CTL_SCRIPT%" (
  echo [INFO] 使用 Node 运行时启动 HiNetManager: %NODE_EXE%
  "%NODE_EXE%" "%CTL_SCRIPT%" start %*
  exit /b !errorlevel!
)

echo [WARN] 未检测到内置 bin\node.exe 或系统 Node.js，切换为纯离线模式启动核心与托盘...
if exist "%RESCUE_CMD%" (
  call "%RESCUE_CMD%" --restore
  set "RC=!errorlevel!"
  if exist "%DESKTOP_EXE%" (
    start "" "%DESKTOP_EXE%" --hub-url http://127.0.0.1:19091/ --minimized
  )
  exit /b !RC!
)

echo [ERROR] 未找到 %RESCUE_CMD%，无法启动。
exit /b 1
