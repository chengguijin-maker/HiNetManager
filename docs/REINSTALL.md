# HiNetManager 重装与换机恢复手册

本手册面向 Windows 11 宿主 + WSL2（`mirrored` 网络模式）双端环境，提供 **HiNetManager** 从零安装、换机迁移、非源码资产拉齐到验收与回滚的完整 7 步闭环指南。

> 所有路径均以契约变量（`${AGENTS_ROOT}`、`${APPS_ROOT}`、`${DEV_ROOT}`、`${DEV_CACHE}`、`${DEV_TMP}`、`${DEV_LOGS}`、`${DEV_2REMOVE}`）表达，请确保已通过 `device-ctx` 完成本机环境变量落地。

## 1. 前置环境准备

1. **Node.js**：Windows 与 WSL2 均安装 Node.js 22+（`node -v` 校验）。
2. **Go 工具链（WSL2 编译用）**：安装 Go 1.20+（推荐 1.27+）至 `${APPS_ROOT}/go`，并将模块与构建缓存指向 `${DEV_CACHE}/go`：
   ```bash
   export PATH="${APPS_ROOT}/go/bin:$PATH"
   export GOPATH="${DEV_CACHE}/go"
   export GOMODCACHE="${DEV_CACHE}/go/pkg/mod"
   export GOCACHE="${DEV_CACHE}/go/build"
   ```
3. **Windows 静默提权（`gsudo` + `\fix-uac`）**：安装 `gsudo`（`sudo.exe`），并在 Windows 管理员终端执行一次：
   ```powershell
   pwsh -NoProfile -ExecutionPolicy Bypass -File "$env:AGENTS_ROOT\skills\device-ctx\scripts\fix-uac.ps1" -Action Install
   ```
4. **WSL2 网络配置（`%USERPROFILE%\.wslconfig`）**：确保开启镜像网络与 DNS 隧道：
   ```ini
   [wsl2]
   networkingMode=mirrored
   dnsTunneling=true
   ```
   修改后在 Windows 终端执行 `wsl --shutdown` 生效。
5. **`hi-duo-net` 双网卡别名与模式**：
   - 将 Windows 办公网卡重命名为 **`办公`**，公网网卡重命名为 **`NET`**；
   - 配置 `office_default_route_mode: "metric"`（锁定 `public_interface_metric` < `office_interface_metric`），并执行 `Apply`（详见 `${AGENTS_ROOT}/skills/hi-duo-net/SKILL.md`）。

## 2. 拉取源码与跨平台编译

```bash
git clone -b hinet-v1 https://github.com/chengguijin-maker/HiNetManager.git "${DEV_ROOT}/workspace/HiNetManager"
cd "${DEV_ROOT}/workspace/HiNetManager"

# 安装 Node 依赖（standard yaml 库）
npm install

# 编译 Linux amd64 (bin/HiNetManager)、Windows amd64 (bin/HiNetManager.exe) 与桌面托盘客户端 (bin/HiNetDesktop.exe)
export GOCACHE="${DEV_CACHE}/go-build"
export GOMODCACHE="${DEV_CACHE}/go/pkg/mod"
make hinet-linux && make hinet-windows && make hinet-desktop

# 校验版本输出与单测
./bin/HiNetManager -v
node --test hinet/tests/*.test.mjs
```

## 3. 拉齐非源码资产

以下运行时大文件与第三方静态资源不随 Git 仓库分发，需按目录拉齐：

1. **Wintun 驱动（官方 0.14.1 amd64）**：
   - 下载官方 `wintun-0.14.1.zip`，提取 `wintun/bin/amd64/wintun.dll` 分别放入：
     - `${APPS_ROOT}/HiNetManager/bin/wintun.dll`
     - `${DEV_CACHE}/HiNetManager/wintun.dll`
2. **Windows 系统代理工具（`bin/sysproxy.exe`）**：
   - 将开源 `getlantern/sysproxy-cmd`（x64 Windows 发行版）放入 `${DEV_ROOT}/workspace/HiNetManager/bin/sysproxy.exe`（由 `deploy-win.mjs` 自动同步至 `${APPS_ROOT}/HiNetManager/bin/sysproxy.exe`），供 `system_proxy` 模式与回滚清理使用。
3. **Zashboard WebUI**：
   - 下载 `Zephyruso/zashboard` 发布包 `dist.zip`，解压至 `${DEV_CACHE}/HiNetManager/ui/`（确保 `index.html` 与 `assets/` 直接位于该目录下）。
4. **规则与 GeoIP 文件（4 个 `.mrs` + GeoIP）**：
   - 执行原子更新命令自动拉齐 `gfw.mrs`、`cn-domain.mrs`、`cn-ip.mrs`、`private-domain.mrs` 及 `geoip.metadb`、`geoip.dat` 至 `${DEV_CACHE}/HiNetManager/rules/`：
     ```bash
     node hinet/hinet-ctl.mjs update-rules --platform windows
     ```

## 4. 部署到 Windows 宿主目录

1. 检查并放行 `${APPS_ROOT}\HiNetManager` 目录白名单：
   ```bash
   node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/device-ctx.mjs" fs-show
   # 若为 strict 模式且未放行，执行：
   node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/device-ctx.mjs" fs-allow "${APPS_ROOT}\\HiNetManager" --confirmed
   ```
2. 执行部署脚本同步二进制（`HiNetManager.exe`、`HiNetDesktop.exe`、`wintun.dll`、`sysproxy.exe`）、控制器与规则模板至 `${APPS_ROOT}/HiNetManager/`：
   ```bash
   node hinet/deploy-win.mjs
   ```

## 5. 恢复凭据与 `hi-runtime` 接入

1. **恢复凭据库**：通过 `device-ctx` 凭据恢复流程还原加密凭据库，核实订阅凭据 `sublink-52oranges` 可读（`hinet/hinet-rules.yaml` 仅引用 `cred_id`，不存明文 URL）：
   ```bash
   node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/device-ctx.mjs" cred-check --deep
   ```
2. **双端环境与服务主档同步**：
   ```bash
   node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/device-ctx.mjs" sync --apply --confirmed
   node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/device-ctx.mjs" check
   ```
3. **双端重启 `hi-runtime` 常驻**，使其加载最新的 `HiNetManager`（`win_pinned`）服务定义：
   ```bash
   node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" daemon restart
   ```

## 6. 启动与端到端验收

1. **两级离线 Dry-Run + 启动服务（含桌面托盘客户端）**：
   ```bash
   node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" dry-run
   node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" start
   node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" desktop --minimized
   ```
2. **全面体检**（确认 `ok: true` 且 `issues` 与 `legacyTasks.residual` 均为空）：
   ```bash
   node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" doctor
   ```
3. **双 WebUI 与连通性验证**：
   - 浏览器打开 `http://127.0.0.1:19091/`（HiNet 全局中心控制台）与 `http://127.0.0.1:19090/ui/`（Zashboard 实时面板），确认面板加载正常；
   - 分别在 Windows 与 WSL2 验证公网裸连（如 `baidu.com` / `google.com`）与 `127.0.0.1:10820`（飞书/信鸿办公专口）及 `127.0.0.1:17890`（主混合代理口）可用性；
   - **后续二次开发**：如需修改规则或调试 Hub，务必使用 `node hinet/hinet-ctl.mjs dev-sandbox start --platform windows`（独立 `29090`/`29091` 端口 + 强制无 TUN），桌面端调试可使用 `hinet-service.mjs desktop --sandbox` 或 `HiNetDesktop.exe --hub-url http://127.0.0.1:29091/`，禁止直接对线上主实例试错。

## 7. 常见重装坑速查与安全卸载

### 常见坑速查表

| 序号 | 现象 / 报错 | 根因 | 处置方式 |
|---:|---|---|---|
| 1 | TUN 启动失败或提示缺少 `wintun.dll` | 未放置 64 位 `wintun.dll` | 确认 `wintun 0.14.1 amd64` 的 `wintun.dll` 已放入 `${APPS_ROOT}/HiNetManager/bin/` 与 `${DEV_CACHE}/HiNetManager/` |
| 2 | 启动时弹出 UAC 确认框或后台启动失败 | 未安装 `gsudo` 或未部署 `\fix-uac` | 安装 `gsudo` 并执行 `fix-uac.ps1 -Action Install`，确认 `sudo.exe` 可无窗提权 |
| 3 | `doctor` 或 `gen-config` 提示降级为单网卡 | Windows 网卡别名不是 `办公` / `NET` | 在 Windows 网络适配器中重命名为 `办公` 与 `NET`，或使用 `--office-if` / `--public-if` 显式指定 |
| 4 | WSL2 无法访问 `19090` / `17890` / `10820` | `.wslconfig` 未启用 `mirrored` | 配置 `networkingMode=mirrored` 与 `dnsTunneling=true` 后执行 `wsl --shutdown` 重启 WSL2 |
| 5 | `10820` 端口冲突或被抢占 | 残留旧版 `ClashParty` / `v2rayN` / `\mihomo-party` 任务 | 停止残留进程并备份删除旧计划任务 `\mihomo-party`，切勿直接删除配置前强杀 |

### 安全卸载与回滚

禁止直接永久删除运行目录或缓存；需停用或回滚时，先停止服务，再将文件搬移至 `${DEV_2REMOVE}`：

```bash
# 1. 停止 HiNetManager 服务
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" stop

# 2. 将部署目录与缓存搬移至移除区（Windows / WSL 对应路径）
# 例如将 ${APPS_ROOT}/HiNetManager 搬移至 ${DEV_2REMOVE}/HiNetManager
```
