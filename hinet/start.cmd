@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

rem HiNetManager Portable One-Click Launcher (start.cmd)
rem 调用系统 node.exe 启动全套服务；找不到 Node.js 时绝不强杀已运行核心，仅在核心未运行时离线拉起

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

echo [WARN] 未检测到系统 Node.js，无法启动 19091 管理界面。
set "HAS_CORE=0"
tasklist /FI "IMAGENAME eq HiNetManager.exe" 2>nul | find /I "HiNetManager.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq concord.exe" 2>nul | find /I "concord.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq mihomo.exe" 2>nul | find /I "mihomo.exe" >nul && set "HAS_CORE=1"
if "%HAS_CORE%"=="1" (
  echo [INFO] 检测到核心进程（HiNetManager.exe / concord.exe / mihomo.exe）已在运行，保持核心不动（绝不执行强制重启恢复）。
  if exist "%DESKTOP_EXE%" (
    start "" "%DESKTOP_EXE%" --hub-url http://127.0.0.1:19091/ --minimized
  )
  exit /b 0
)

echo [INFO] 当前未检测到运行中的核心，尝试通过 rescue.cmd --restore 离线拉起核心与托盘...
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
