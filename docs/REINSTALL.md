# HiNetManager 重装与换机恢复手册

本手册面向 Windows 11 宿主 + WSL2（`mirrored` 网络模式）双端环境，提供 **HiNetManager** 从零安装、换机迁移、非源码资产拉齐、应急逃生到验收与回滚的完整指南。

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
2. 执行部署脚本同步二进制（`HiNetManager.exe`、`HiNetDesktop.exe`、`wintun.dll`、`sysproxy.exe`）、控制器、规则模板与零依赖应急脚本 `rescue.cmd` 至 `${APPS_ROOT}/HiNetManager/`：
   ```bash
   node hinet/deploy-win.mjs
   ```
   - **规则保护（默认不覆盖）**：仓库 `hinet/hinet-rules.yaml` 始终同步为模板 `${APPS_ROOT}/HiNetManager/hinet/hinet-rules.template.yaml`；线上用户规则位于 `${DEV_CACHE}/HiNetManager/hinet-rules.yaml`，仅在首次不存在时初始化复制，已存在时默认绝对不覆盖（输出 `rulesPreserved: true`）。如需以仓库模板强制覆盖，必须显式传入 `--overwrite-rules`（覆盖前自动备份至 `hinet-rules.yaml.bak`）：
     ```bash
     node hinet/deploy-win.mjs --overwrite-rules
     ```
   - **二进制安全替换与重启提示**：二进制哈希变化时先备份旧版本为 `<exe>.prev` 再原子替换；若被运行中进程占用则清理临时文件并保留原文件。仅 JS/Hub 文件变动时只需执行 `node hinet/hinet-ctl.mjs hub-restart`（不动网络核心），核心二进制变化时请在维护窗口重启核心。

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

## 7. 便携式布局与断网应急恢复（零依赖 30 秒逃生）

HiNetManager 采用**便携式自包含布局**：所有程序与可变数据均锚定在自身根目录 `<APP_HOME>` 下（零环境变量依赖，整包拷贝即可迁移；仅在需要自定义数据区时支持 `--data-dir` 或 `HINET_DATA_DIR`）：
- 程序区（升级覆盖）：`<APP_HOME>/bin/`（含可选内置 `node.exe`）、`<APP_HOME>/hinet/`、`<APP_HOME>/start.cmd`、`<APP_HOME>/rescue.cmd`
- 数据区（升级永不覆写）：`<APP_HOME>/data/`（含 `hinet-rules.yaml`、`last-known-good/`、`snapshots/`、`providers/`、`rules/`、`ui/`、`runtime/`、`logs/`；生成的运行配置全部使用相对路径，整包换盘符/改目录名直接生效）
- 一键导出绿色便携包：`node hinet/deploy-win.mjs --pack <目标目录>`；新电脑双击 `<APP_HOME>/start.cmd` 即可启动（优先使用 `bin/node.exe`，无 Node.js 时自动降级离线拉起核心与托盘）。

出现断网、管理界面离线或坏配置导致核心异常时，按以下三级零依赖方式快速逃生（前两级完全不依赖 Node.js、WSL2 与外网）：

1. **托盘右键应急菜单（首选，直接操作本机进程）**：
   - **核心正常但管理界面离线**：托盘显示琥珀色提示 `HiNetManager (核心正常 | 管理界面离线)`，右键执行 **`应急: 仅重启管理界面 (不动核心)`** 刷新 `19091` 面板，不中断现有网络。
   - **核心离线或配置异常**：右键执行 **`应急: 恢复上次正常网络`**，直接用 `<APP_HOME>\data\last-known-good\runtime-config.yaml` 离线拉起核心。
   - **立即退出接管**：右键执行 **`应急: 退回 Windows 原生网络 (停接管)`**，仅当系统代理指向 `127.0.0.1:17890` 时关闭系统代理（保留其他外部代理或 ProxyGuard），并终止核心释放 TUN 网卡。
2. **零依赖应急脚本 `<APP_HOME>\rescue.cmd`**（托盘未启动或不可用时）：
   - 双击进入交互菜单，或直接在 Windows 终端/管理员命令行执行：
     ```cmd
     rescue.cmd --restore   :: 校验并用 data\last-known-good\runtime-config.yaml 离线拉起核心
     rescue.cmd --native    :: 仅在系统代理为 127.0.0.1:17890 时关闭代理并停核心，退回原生双网卡
     rescue.cmd --diag      :: 离线检查进程、19090/19091/17890/17820 端口、系统代理、兜底配置与最近 20 行日志
     ```
3. **CLI 离线回滚（Node.js 可用且核心已死/控制口不可达时）**：
   ```bash
   # 直接基于 data/last-known-good 离线拉起核心并还原用户规则（不联网、不重新生成配置）
   node hinet/hinet-ctl.mjs rollback --offline
   # 或指定历史快照 ID 离线恢复
   node hinet/hinet-ctl.mjs rollback --offline --id <snapshotId>
   ```

## 8. 常见重装坑速查与安全卸载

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
