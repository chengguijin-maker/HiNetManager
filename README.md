# HiNetManager

**HiNetManager** 是基于开源项目 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 按 **GPL-3.0** 协议派生构建的多网络分流、防 DNS 泄漏、Windows Wintun TUN / 系统代理接管与全局中心 Web / 桌面客户端管理工具（当前版本 **v3.0**）。

## 双 WebUI 入口

- **HiNet 全局中心 Web 控制台**：`http://127.0.0.1:19091/`（支持多订阅源可视化增删与单源独立刷新、动态 Zashboard 地址注入、顶部 `办公`/`NET`/`Meta TUN` 三网卡与核心端口态势胶囊、P2 专道预设目标选择、P1–P6 规则与 DNS 可视化模拟器及样例芯片、快照回滚与全面体检；写操作严格校验 `127.0.0.1` / `localhost` 来源）。
- **Zashboard 实时面板**：`http://127.0.0.1:19090/ui/`（原生实时连接、节点测速与策略组切换面板，亦可直接在全局中心控制台内嵌页签动态加载或外部浏览器打开）。

## v2.0 核心架构与成熟组件复用

- **原生适配器与成熟组件复用**：
  - 使用标准 `yaml`（`^2.7.0`）库读写 `hinet/hinet-rules.yaml` 与生成运行态配置，零手写缩进解析；
  - 使用内核原生 `proxy-providers`（支持多订阅 `subscriptions`，凭据引用 `cred_id: sublink-52oranges`，不存明文 URL）与 `share_links`（通过内核原生 `ConvertsV2Ray` 解析单链接，自动缓存至 `${DEV_CACHE}/HiNetManager/providers/`）；
  - 使用内核原生 HTTP `rule-providers`（预置 `gfw` / `cn-domain` / `cn-ip` / `private-domain` 共 4 个 `.mrs` 规则集 + `geoip.metadb` / `geoip.dat`）；
  - 集成开源 `getlantern/sysproxy-cmd`（`bin/sysproxy.exe`）实现可靠的 Windows 系统代理接管与清理。
- **三种接管模式（`takeover_mode`）**：
  - `tun`（默认）：Windows Wintun TUN 全局接管，固定 **`stack: gvisor` + `mtu: 1400` + `gso: false`**（原生兼容 WSL2 `mirrored` 模式，排除 `100.64.0.0/10` / `224.0.0.0/4` 等内网与组播段），经 `gsudo` 静默提权拉起与清理；
  - `system_proxy`：通过 `bin/sysproxy.exe` 接管 Windows 系统代理；
  - `port_only`：仅监听本地代理端口，不接管全局流量。
- **双网络场景（`profile_mode`）**：
  - `company_direct`（默认）：`🚀 海外代理` 首选 `🌐 互联网直连`，适合日常办公与内网优先；
  - `cn_anti_gfw`：启用 `RULE-SET,gfw,🚀 海外代理`，`🚀 海外代理` 首选 `⚡ 自动测速`（`url-test`），`dns.fallback` 绑定 `#⚡ 自动测速`。
- **通用 P2 入口应用专道（`app_listeners`）与 4 类出口**：
  - 4 类清晰出口：`🔁 本机回环`、`🏠 本地局域网`（`NET`）、`🏢 办公内网`（`办公`）、`🌐 互联网直连`（`NET`），配合 `🚀 海外代理` / `⚡ 自动测速` / `🛡️ 故障转移`；
  - 支持自定义入口专道 `app_listeners`（默认保留 `10820` 作为 `飞书 / lark-cli 纯办公内网专道`，`17820` 作为 `office-mixed` 办公备用口），默认 `allow-lan: true`（`bind-address: "*"`）。
- **防 DNS 泄漏与 6 层优先级规则 + 模拟器**：
  - 开启 `unified-delay: true`、`tcp-concurrent: true`、`global-client-fingerprint: chrome`、`dns.enhanced-mode: redir-host`、`sniffer`（HTTP/TLS/QUIC 嗅探）与纯 IP DoH `fallback`（`1.1.1.1` / `8.8.8.8`），并将微软 NCSI（`msftconnecttest.com` / `msftncsi.com`）自动加入直连与嗅探跳过列表；
  - 6 层规则顺序：**P1** `route_exclude_address` → **P2** `app_listeners`（`inPort` 专道）→ **P3** `bypass_processes` / `office_processes` → **P4** NCSI & `custom.{office,direct,proxy}` → **P5** 回环/内网 & `office_domains`/`feishu_domains` & `gfw`/`cn-domain`/`cn-ip` → **P6** `MATCH,🚀 海外代理`；提供 `simulate` 命令与 Web 模拟器实时推演匹配路径。

## v3.0 Go 原生系统托盘 + WebView2 本地桌面客户端（`HiNetDesktop.exe`）

- **架构定位与物理隔离**：极轻量独立 Go + `go-webview2` 桌面壳，与后台 `HiNetManager` 网络服务完全物理隔离；采用「托盘守护 + `--window-worker` WebView2 子进程」架构，点击窗口右上角 `×` 关闭即彻底销毁渲染子进程并释放 WebView2 内存，托盘常驻右下角随时秒开，**退出托盘绝不影响后台网络 / TUN 持续运行**。
- **托盘能力**：
  - **四色状态指示灯**（每 5 秒轮询 `/api/overview`）：绿色 = `tun`、蓝色 = `system_proxy`、琥珀色 = `port_only` 或 `dev-sandbox`、红色 = 离线；
  - **交互操作**：左键单击/双击打开或置顶窗口（单实例 Named Mutex 互斥唤醒）；右键菜单支持一键切换 3 种接管模式、2 种分流场景、打开全局中心 / Zashboard 面板、立即刷新与退出托盘。
- **编译与部署**：
  ```bash
  export PATH="${APPS_ROOT}/go/bin:$PATH"
  export GOCACHE="${DEV_CACHE}/go-build"
  export GOMODCACHE="${DEV_CACHE}/go/pkg/mod"
  make hinet-desktop                      # 产出 bin/HiNetDesktop.exe
  node hinet/deploy-win.mjs               # 自动同步至 ${APPS_ROOT}\HiNetManager\bin\
  ```
- **启动与沙箱调试**：
  ```bash
  # 启动/查看/停止桌面托盘客户端（或在 network-split.ps1 选择 -Action HiNet-Desktop / 菜单 19）
  node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" desktop [--minimized] [--sandbox] [--stop] [--status]

  # 日常开发连接隔离沙箱（29091）
  HiNetDesktop.exe --hub-url http://127.0.0.1:29091/
  ```

## 安全变更与双实例隔离开发规范（防断网铁律）

1. **两级离线 Dry-Run 护栏**：所有配置修改、模式/场景切换或热重载均强制先执行 `dry-run`：
   - **Stage 1**：调用 `HiNetManager.exe -t` 校验 YAML 与规则语法；
   - **Stage 2**：自动生成禁用 TUN（`tun.enable: false`）与动态空闲端口的旁路沙箱实例（≤4s），校验 `/version`、`/proxies`、`/providers/proxies`、`/providers/rules` 全部返回 `200` 后立即销毁。
2. **快照与 5 秒死人开关（Dead-Man's Switch）**：每次变更前自动在 `${DEV_CACHE}/HiNetManager/snapshots/` 留存快照（最多 15 份，支持随时 `rollback`）；应用后执行 5 秒连通性自检（`/version` + `Meta` 网卡状态 + 公网探针），失败则自动回滚至上一可用快照（极端情况下自动降级关闭 TUN 与系统代理并刷新 DNS）。
3. **日常二次开发/调试必须使用 `dev-sandbox`**：线上主实例（`19090` / `19091` / `Meta` Wintun）运行期间，**严禁直接对其执行 `stop` / `restart` / `reload` / `set-mode` 试错**！请使用完全隔离的双实例开发沙箱：
   ```bash
   # 启动隔离沙箱（独立 ${DEV_TMP}/HiNetManager/dev-sandbox/、端口 +10000 偏移、强制无 TUN、跳过 sysproxy）
   node hinet/hinet-ctl.mjs dev-sandbox start --platform windows
   # 沙箱控制台: http://127.0.0.1:29091/ | 沙箱 Zashboard: http://127.0.0.1:29090/ui/
   # 沙箱代理口: Mixed 27890 / Office 27820 / 飞书专口 20820

   # 查看状态 / 仅停止沙箱双进程（绝不影响线上主实例）
   node hinet/hinet-ctl.mjs dev-sandbox status --platform windows
   node hinet/hinet-ctl.mjs dev-sandbox stop --platform windows
   ```

## 从源码编译

```bash
# 编译 Linux amd64 版本 -> bin/HiNetManager
make hinet-linux

# 交叉编译 Windows amd64 版本 -> bin/HiNetManager.exe
make hinet-windows

# 编译 Go 原生系统托盘 + WebView2 桌面客户端 -> bin/HiNetDesktop.exe
GOCACHE="${DEV_CACHE}/go-build" GOMODCACHE="${DEV_CACHE}/go/pkg/mod" make hinet-desktop

# 安装 Node 依赖（yaml）并运行单元测试
npm install
node --test hinet/tests/*.test.mjs
```

## 服务控制常用命令

```bash
# 经 hi-runtime 服务接口统一管控（Windows 本地 & WSL2 win-bridge 通用）
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" start|stop|restart|status|reload|decide

# 体检、规则更新、两级 Dry-Run、快照回滚、模式/场景切换、模拟器与隔离沙箱
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" doctor
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" update-rules
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" dry-run
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" snapshots
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" rollback [snapshot-id]
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" set-mode <tun|system_proxy|port_only>
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" set-profile <company_direct|cn_anti_gfw>
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" simulate --domain github.com
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" dev-sandbox <start|stop|status>
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" desktop [--minimized] [--sandbox] [--stop] [--status]
```

## 重装与换机恢复

从零安装、非源码资产（`wintun.dll` / `sysproxy.exe` / WebUI / 4 个 `.mrs` 规则集）拉齐、凭据与 `hi-runtime` 恢复、常见坑速查及安全卸载回滚，请参见完整指南：[docs/REINSTALL.md](docs/REINSTALL.md)。

## 开源协议与致谢

- 本项目遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，完整协议文本见 [LICENSE](LICENSE)。
- 本项目基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 派生构建，保留上游全部版权声明，特此向 `MetaCubeX` 团队及所有上游贡献者致谢。
- 配套 WebUI 与系统代理工具感谢 [Zephyruso/zashboard](https://github.com/Zephyruso/zashboard) 与 [getlantern/sysproxy-cmd](https://github.com/getlantern/sysproxy-cmd)。
