@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

rem HiNetManager Zero-Dependency Windows Rescue Script
rem Pure Windows commands only (no Node.js / WSL2 / Internet required)

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "BIN_DIR=%SCRIPT_DIR%\bin"
set "HINET_EXE=%BIN_DIR%\HiNetManager.exe"
set "CORE_ENGINE=mihomo"
if exist "%HINET_EXE%.engine" (
  for /f "usebackq delims=" %%E in ("%HINET_EXE%.engine") do (
    if /I "%%E"=="concord" set "CORE_ENGINE=concord"
  )
)

if defined HINET_DATA_DIR (
  set "DATA_DIR=%HINET_DATA_DIR%"
) else (
  set "DATA_DIR=%SCRIPT_DIR%\data"
)
if "%DATA_DIR:~-1%"=="\" set "DATA_DIR=%DATA_DIR:~0,-1%"
set "CACHE_DIR=%DATA_DIR%"
set "TMP_DIR=%DATA_DIR%\runtime"
set "LOG_FILE=%DATA_DIR%\logs\HiNetManager.log"

set "LKG_DIR=%DATA_DIR%\last-known-good"
set "LKG_CFG=%LKG_DIR%\runtime-config.yaml"
set "USER_RULES=%DATA_DIR%\hinet-rules.yaml"
set "SAFE_PATHS=%DATA_DIR%;%LKG_DIR%;%DATA_DIR%\providers;%DATA_DIR%\rules;%DATA_DIR%\ui;%TMP_DIR%"

set "GSUDO_EXE="
if defined GSUDO_PATH if exist "%GSUDO_PATH%" set "GSUDO_EXE=%GSUDO_PATH%"
if not defined GSUDO_EXE if exist "C:\Program Files\gsudo\Current\sudo.exe" set "GSUDO_EXE=C:\Program Files\gsudo\Current\sudo.exe"
if not defined GSUDO_EXE if exist "C:\Program Files\gsudo\gsudo.exe" set "GSUDO_EXE=C:\Program Files\gsudo\gsudo.exe"

if "%~1"=="" goto :MENU
if /I "%~1"=="--restore" (
  call :DO_RESTORE
  exit /b !errorlevel!
)
if /I "%~1"=="/restore" (
  call :DO_RESTORE
  exit /b !errorlevel!
)
if /I "%~1"=="--native" (
  call :DO_NATIVE
  exit /b !errorlevel!
)
if /I "%~1"=="/native" (
  call :DO_NATIVE
  exit /b !errorlevel!
)
if /I "%~1"=="--diag" (
  call :DO_DIAG
  exit /b !errorlevel!
)
if /I "%~1"=="/diag" (
  call :DO_DIAG
  exit /b !errorlevel!
)
if /I "%~1"=="--help" (
  call :DO_HELP
  exit /b 0
)
if /I "%~1"=="-h" (
  call :DO_HELP
  exit /b 0
)
if /I "%~1"=="/?" (
  call :DO_HELP
  exit /b 0
)

echo [ERROR] 未知参数: %~1
call :DO_HELP
exit /b 1

:DO_HELP
echo.
echo HiNetManager 零依赖 Windows 应急恢复脚本 (rescue.cmd)
echo 用法:
echo   rescue.cmd              打开交互式应急菜单
echo   rescue.cmd --restore    离线恢复上次正常网络 (加载 last-known-good 配置)
echo   rescue.cmd --native     紧急退回 Windows 原生网络 (仅清理 127.0.0.1:17890 代理并停核心)
echo   rescue.cmd --diag       快速离线诊断 (进程 / 端口 / 系统代理 / 配置 / 日志)
echo   rescue.cmd --help       显示本帮助信息
echo.
echo 路径解析 (便携式自包含):
echo   APP_HOME   = %SCRIPT_DIR%
echo   BIN_DIR    = %BIN_DIR%
echo   DATA_DIR   = %DATA_DIR%
echo   LKG_CFG    = %LKG_CFG%
echo   LOG_FILE   = %LOG_FILE%
exit /b 0

:MENU
echo.
echo ============================================================
echo   HiNetManager 零依赖应急恢复工具 (30 秒断网逃生)
echo ============================================================
echo   程序目录: %BIN_DIR%
echo   数据目录: %DATA_DIR%
echo   兜底配置: %LKG_CFG%
echo ------------------------------------------------------------
echo   [1] 恢复上次正常网络 (Restore last-known-good)
echo   [2] 紧急退回 Windows 原生网络 (停接管 / 保留合规代理)
echo   [3] 快速离线诊断 (进程 / 端口 / 代理 / 日志)
echo   [0] 退出
echo ============================================================
set "CHOICE="
set /p "CHOICE=请选择操作 [0-3]: "
if "%CHOICE%"=="1" (
  call :DO_RESTORE
  pause
  goto :MENU
)
if "%CHOICE%"=="2" (
  call :DO_NATIVE
  pause
  goto :MENU
)
if "%CHOICE%"=="3" (
  call :DO_DIAG
  pause
  goto :MENU
)
if "%CHOICE%"=="0" exit /b 0
echo [WARN] 无效选项: %CHOICE%
goto :MENU

:STOP_HINET_KERNEL
echo [STEP] 检查并停止残留 HiNetManager.exe / concord.exe / mihomo.exe 进程...
set "HAS_CORE=0"
tasklist /FI "IMAGENAME eq HiNetManager.exe" 2>nul | find /I "HiNetManager.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq concord.exe" 2>nul | find /I "concord.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq mihomo.exe" 2>nul | find /I "mihomo.exe" >nul && set "HAS_CORE=1"
if "%HAS_CORE%"=="0" (
  echo [INFO] 当前未检测到运行中的 HiNetManager.exe / concord.exe / mihomo.exe。
  exit /b 0
)

taskkill /IM HiNetManager.exe /F >nul 2>&1
taskkill /IM concord.exe /F >nul 2>&1
taskkill /IM mihomo.exe /F >nul 2>&1
ping -n 2 127.0.0.1 >nul
set "HAS_CORE=0"
tasklist /FI "IMAGENAME eq HiNetManager.exe" 2>nul | find /I "HiNetManager.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq concord.exe" 2>nul | find /I "concord.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq mihomo.exe" 2>nul | find /I "mihomo.exe" >nul && set "HAS_CORE=1"
if "%HAS_CORE%"=="0" (
  echo [OK] 已停止运行中的核心进程。
  exit /b 0
)

echo [WARN] 普通权限无法终止提权运行的核心进程，尝试提权停止...
if defined GSUDO_EXE goto :STOP_WITH_GSUDO
powershell -NoProfile -Command "Start-Process -FilePath 'taskkill.exe' -ArgumentList @('/IM','HiNetManager.exe','/IM','concord.exe','/IM','mihomo.exe','/F') -Verb RunAs -WindowStyle Hidden -Wait" >nul 2>&1
goto :STOP_VERIFY

:STOP_WITH_GSUDO
"%GSUDO_EXE%" taskkill /IM HiNetManager.exe /F >nul 2>&1
"%GSUDO_EXE%" taskkill /IM concord.exe /F >nul 2>&1
"%GSUDO_EXE%" taskkill /IM mihomo.exe /F >nul 2>&1

:STOP_VERIFY
ping -n 2 127.0.0.1 >nul
set "HAS_CORE=0"
tasklist /FI "IMAGENAME eq HiNetManager.exe" 2>nul | find /I "HiNetManager.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq concord.exe" 2>nul | find /I "concord.exe" >nul && set "HAS_CORE=1"
tasklist /FI "IMAGENAME eq mihomo.exe" 2>nul | find /I "mihomo.exe" >nul && set "HAS_CORE=1"
if "%HAS_CORE%"=="0" (
  echo [OK] 已通过提权停止核心进程。
  exit /b 0
)
echo [ERROR] 仍无法终止核心进程，请右键以管理员身份运行 rescue.cmd 后重试。
exit /b 1

:CHECK_AND_RESTORE_WEAK_HOST
echo [STEP] 检查非 TUN 网卡 WeakHostSend 状态（强主机模型必须为 Disabled，避免双网卡绑定失效与 TUN 回环风暴）...
powershell -NoProfile -Command "$enabled=@(Get-NetIPInterface -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.InterfaceAlias -notmatch 'Meta|Wintun|Concord|Loopback|^tun\d*$|^utun\d*$' -and $_.WeakHostSend -eq 'Enabled' }); if($enabled.Count -eq 0){ Write-Output '[OK] 所有非 TUN 网卡 WeakHostSend=Disabled（Strong Host 正常）。'; exit 0 }; Write-Output ('[WARN] 检测到异常 WeakHostSend=Enabled 网卡: ' + (($enabled | Select-Object -ExpandProperty InterfaceAlias -Unique) -join ', ')); if('%~1' -eq 'restore'){ foreach($if in $enabled){ try { Set-NetIPInterface -InterfaceIndex $if.InterfaceIndex -AddressFamily IPv4 -WeakHostSend Disabled -EA Stop; Write-Output ('[OK] 已恢复 WeakHostSend=Disabled: ' + $if.InterfaceAlias) } catch { Write-Output ('[WARN] 恢复失败（需管理员权限）: ' + $if.InterfaceAlias + ' -> 请以管理员运行: Set-NetIPInterface -InterfaceIndex ' + $if.InterfaceIndex + ' -AddressFamily IPv4 -WeakHostSend Disabled') } } } else { Write-Output '[HINT] WeakHostSend=Enabled 会导致双网卡分流失效与 TUN 回环，请执行 rescue.cmd --native 或以管理员将其设为 Disabled。' }"
exit /b 0

:LAUNCH_KERNEL
net session >nul 2>&1
if not errorlevel 1 (
  if /I "%CORE_ENGINE%"=="concord" (
    start "HiNetManager-Rescue" /MIN "%HINET_EXE%" run -d "%CACHE_DIR%" -c "%LKG_CFG%"
  ) else (
    start "HiNetManager-Rescue" /MIN "%HINET_EXE%" -d "%CACHE_DIR%" -f "%LKG_CFG%"
  )
  exit /b 0
)
echo [WARN] 当前非管理员权限，TUN 模式需要管理员提权。
if defined GSUDO_EXE goto :LAUNCH_WITH_GSUDO
echo [INFO] 尝试通过 UAC 提权并在提权环境内注入 SAFE_PATHS 后拉起核心（如被拦截，请右键以管理员身份运行 rescue.cmd）...
powershell -NoProfile -Command "$sq=[string][char]39; $argPart=if($env:CORE_ENGINE -eq 'concord'){ '@('+$sq+'run'+$sq+','+$sq+'-d'+$sq+','+$sq+$env:CACHE_DIR.Replace($sq,$sq+$sq)+$sq+','+$sq+'-c'+$sq+','+$sq+$env:LKG_CFG.Replace($sq,$sq+$sq)+$sq+')' } else { '@('+$sq+'-d'+$sq+','+$sq+$env:CACHE_DIR.Replace($sq,$sq+$sq)+$sq+','+$sq+'-f'+$sq+','+$sq+$env:LKG_CFG.Replace($sq,$sq+$sq)+$sq+')' }; $inner='$env:SAFE_PATHS='+$sq+$env:SAFE_PATHS.Replace($sq,$sq+$sq)+$sq+'; Start-Process -FilePath '+$sq+$env:HINET_EXE.Replace($sq,$sq+$sq)+$sq+' -ArgumentList '+$argPart+' -WindowStyle Minimized'; $enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner)); Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-WindowStyle','Hidden','-EncodedCommand',$enc) -Verb RunAs -Wait"
exit /b %errorlevel%

:LAUNCH_WITH_GSUDO
echo [INFO] 检测到 gsudo，尝试提权并在提权环境内注入 SAFE_PATHS 后拉起核心...
powershell -NoProfile -Command "$sq=[string][char]39; $argPart=if($env:CORE_ENGINE -eq 'concord'){ '@('+$sq+'run'+$sq+','+$sq+'-d'+$sq+','+$sq+$env:CACHE_DIR.Replace($sq,$sq+$sq)+$sq+','+$sq+'-c'+$sq+','+$sq+$env:LKG_CFG.Replace($sq,$sq+$sq)+$sq+')' } else { '@('+$sq+'-d'+$sq+','+$sq+$env:CACHE_DIR.Replace($sq,$sq+$sq)+$sq+','+$sq+'-f'+$sq+','+$sq+$env:LKG_CFG.Replace($sq,$sq+$sq)+$sq+')' }; $inner='$env:SAFE_PATHS='+$sq+$env:SAFE_PATHS.Replace($sq,$sq+$sq)+$sq+'; Start-Process -FilePath '+$sq+$env:HINET_EXE.Replace($sq,$sq+$sq)+$sq+' -ArgumentList '+$argPart+' -WindowStyle Minimized'; $enc=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner)); Start-Process -FilePath $env:GSUDO_EXE -ArgumentList @('powershell.exe','-NoProfile','-WindowStyle','Hidden','-EncodedCommand',$enc) -WindowStyle Hidden -Wait"
exit /b %errorlevel%

:DO_RESTORE
echo.
echo [RESTORE] 正在执行离线恢复上次正常网络...
if not exist "%HINET_EXE%" (
  echo [ERROR] 未找到核心可执行文件: %HINET_EXE%
  exit /b 1
)
if not exist "%LKG_CFG%" (
  echo [ERROR] 未找到最后可用配置: %LKG_CFG%
  echo [HINT] 如当前断网，请先执行 "rescue.cmd --native" 退回 Windows 原生双网卡联网。
  exit /b 1
)

echo [STEP] 先离线校验 last-known-good 配置（校验失败绝不停止现役核心）...
set "SAFE_PATHS=%SAFE_PATHS%"
if /I "%CORE_ENGINE%"=="concord" (
  "%HINET_EXE%" -t -c "%LKG_CFG%"
) else (
  "%HINET_EXE%" -t -d "%CACHE_DIR%" -f "%LKG_CFG%"
)
if errorlevel 1 (
  echo [ERROR] last-known-good 配置校验失败，已中止恢复（未停止现役核心）。
  echo [HINT] 如当前断网，请执行 "rescue.cmd --native" 退回 Windows 原生双网卡联网。
  exit /b 1
)

call :STOP_HINET_KERNEL
if errorlevel 1 exit /b 1

echo [STEP] 配置校验通过，正在离线拉起核心（%CORE_ENGINE%）:
if /I "%CORE_ENGINE%"=="concord" (
  echo        "%HINET_EXE%" run -d "%CACHE_DIR%" -c "%LKG_CFG%"
) else (
  echo        "%HINET_EXE%" -d "%CACHE_DIR%" -f "%LKG_CFG%"
)
call :LAUNCH_KERNEL

ping -n 3 127.0.0.1 >nul
set "ALIVE_CORE=0"
tasklist /FI "IMAGENAME eq HiNetManager.exe" 2>nul | find /I "HiNetManager.exe" >nul && set "ALIVE_CORE=1"
tasklist /FI "IMAGENAME eq concord.exe" 2>nul | find /I "concord.exe" >nul && set "ALIVE_CORE=1"
tasklist /FI "IMAGENAME eq mihomo.exe" 2>nul | find /I "mihomo.exe" >nul && set "ALIVE_CORE=1"
if "%ALIVE_CORE%"=="0" (
  echo [ERROR] 未检测到 HiNetManager.exe / concord.exe / mihomo.exe 存活，请右键以管理员身份运行 rescue.cmd 或执行 --diag 查看日志。
  exit /b 1
)
echo [OK] HiNetManager 核心已使用 last-known-good 配置重新拉起。
exit /b 0

:DO_NATIVE
echo.
echo [NATIVE] 正在紧急退回 Windows 原生网络...
set "CUR_PROXY="
if exist "%BIN_DIR%\sysproxy.exe" (
  for /f "usebackq delims=" %%P in (`"%BIN_DIR%\sysproxy.exe" show 2^>nul`) do (
    if not defined CUR_PROXY set "CUR_PROXY=%%P"
  )
  if defined CUR_PROXY (
    echo [INFO] 当前系统代理: !CUR_PROXY!
    echo !CUR_PROXY! | find /I "127.0.0.1:17890" >nul
    if not errorlevel 1 (
      echo [STEP] 命中 HiNetManager 代理 127.0.0.1:17890，正在关闭系统代理...
      "%BIN_DIR%\sysproxy.exe" off 127.0.0.1 17890
      if errorlevel 1 (
        echo [WARN] sysproxy.exe off 返回非零退出码，请检查系统代理设置。
      ) else (
        echo [OK] 已关闭 127.0.0.1:17890 系统代理。
      )
    ) else (
      echo [KEEP] 当前系统代理不是 127.0.0.1:17890，按安全策略保留原代理（不破坏外部代理或 ProxyGuard）。
    )
  ) else (
    echo [INFO] 当前未开启系统代理，跳过 sysproxy.exe off。
  )
) else (
  echo [WARN] 未找到 %BIN_DIR%\sysproxy.exe，跳过系统代理检查。
)

call :STOP_HINET_KERNEL
if errorlevel 1 exit /b 1

call :CHECK_AND_RESTORE_WEAK_HOST restore

echo [OK] 已释放 HiNetManager 接管与 TUN 网卡，Windows 已退回双网卡原生直连。
exit /b 0

:DO_DIAG
echo.
echo ==================== HiNetManager 快速离线诊断 ====================
echo.
echo [1/6] 进程状态 (HiNetManager.exe / concord.exe / mihomo.exe / HiNetDesktop.exe):
tasklist /FI "IMAGENAME eq HiNetManager.exe" 2>nul
tasklist /FI "IMAGENAME eq concord.exe" 2>nul
tasklist /FI "IMAGENAME eq mihomo.exe" 2>nul
tasklist /FI "IMAGENAME eq HiNetDesktop.exe" 2>nul

echo.
echo [2/5] 端口监听 (19090 控制口 / 19091 Hub / 17890 混合代理 / 17820 办公口):
netstat -ano | findstr /C:":19090 " /C:":19091 " /C:":17890 " /C:":17820 "
if errorlevel 1 echo   [INFO] 未检测到上述端口监听。

echo.
echo [3/5] 系统代理状态:
if exist "%BIN_DIR%\sysproxy.exe" (
  set "DIAG_PROXY="
  for /f "usebackq delims=" %%P in (`"%BIN_DIR%\sysproxy.exe" show 2^>nul`) do (
    if not defined DIAG_PROXY set "DIAG_PROXY=%%P"
  )
  if defined DIAG_PROXY (
    echo   sysproxy show : !DIAG_PROXY!
  ) else (
    echo   sysproxy show : [未开启]
  )
) else (
  echo   [MISSING] %BIN_DIR%\sysproxy.exe
)
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable 2>nul | findstr /I "ProxyEnable"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer 2>nul | findstr /I "ProxyServer"

echo.
echo [4/5] 关键离线文件校验:
if exist "%HINET_EXE%" (
  for %%F in ("%HINET_EXE%") do echo   [OK] %%~fF [%%~zF bytes, %%~tF]
) else (
  echo   [MISSING] %HINET_EXE%
)
if exist "%LKG_CFG%" (
  for %%F in ("%LKG_CFG%") do echo   [OK] %%~fF [%%~zF bytes, %%~tF]
) else (
  echo   [MISSING] %LKG_CFG%
)
if exist "%USER_RULES%" (
  for %%F in ("%USER_RULES%") do echo   [OK] %%~fF [%%~zF bytes, %%~tF]
) else (
  echo   [MISSING] %USER_RULES%
)

echo.
echo [5/6] 非 TUN 网卡 WeakHostSend 状态检查:
call :CHECK_AND_RESTORE_WEAK_HOST check

echo.
echo [6/6] 最近 20 行日志 (%LOG_FILE%):
if exist "%LOG_FILE%" (
  powershell -NoProfile -Command "Get-Content -LiteralPath '%LOG_FILE%' -Tail 20 -Encoding UTF8" 2>nul
  if errorlevel 1 type "%LOG_FILE%"
) else (
  echo   [INFO] 日志文件不存在: %LOG_FILE%
)
echo.
echo ===================================================================
exit /b 0
