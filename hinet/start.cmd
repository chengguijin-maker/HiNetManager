@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

rem HiNetManager Portable One-Click Launcher (start.cmd)
rem 调用系统 node.exe 启动全套服务；若系统未安装 Node.js 则自动降级离线拉起核心与托盘

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "BIN_DIR=%SCRIPT_DIR%\bin"
set "CTL_SCRIPT=%SCRIPT_DIR%\hinet\hinet-ctl.mjs"
set "RESCUE_CMD=%SCRIPT_DIR%\rescue.cmd"
set "DESKTOP_EXE=%BIN_DIR%\HiNetDesktop.exe"

set "NODE_EXE="
for /f "delims=" %%N in ('where node.exe 2^>nul') do (
  if not defined NODE_EXE set "NODE_EXE=%%N"
)

if defined NODE_EXE if exist "%CTL_SCRIPT%" (
  echo [INFO] 启动 HiNetManager: %NODE_EXE%
  "%NODE_EXE%" "%CTL_SCRIPT%" start %*
  exit /b !errorlevel!
)

echo [WARN] 未检测到系统 Node.js，切换为纯离线模式启动核心与托盘...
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
