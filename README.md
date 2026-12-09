# HiNetManager

**HiNetManager** 是基于开源项目 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 按 **GPL-3.0** 协议派生构建的多网络分流、防 DNS 泄漏、Windows Wintun TUN 全局接管与 WebUI 管理工具。

## v1 核心特性

- **原生适配 `hi-duo-net` 多网络分流与 4 类清晰出口**：
  - `🔁 本机回环`（`direct`）
  - `🏠 本地局域网`（`direct`，绑定公网网卡 `NET`）
  - `🏢 办公内网`（`direct`，绑定办公网卡 `办公`）
  - `🌐 互联网直连`（`direct`，绑定公网网卡 `NET`）
  - `🚀 海外代理`（`select`：默认首选 **`🌐 互联网直连`**，可选 `⚡ 自动测速` 与全部订阅节点）
- **订阅节点自动合入**：通过 `hinet/hinet-rules.yaml` 中的凭据引用 `subscription.cred_id: sublink-52oranges` 动态拉取（不存明文 URL），仅提取 `proxies` 节点并统一绑定公网网卡 `interface-name: NET`，丢弃复杂机场分组与规则，并自动缓存至 `${DEV_CACHE}/HiNetManager/sub-cache.yaml` 供断网回退。
- **防 DNS 泄漏与精准分流**：启用 `dns.enhanced-mode: redir-host`、`respect-rules: true` 与 `sniffer`（HTTP/TLS/QUIC 嗅探），国内直连 DNS 与 `proxy-server-nameserver` / `direct-nameserver` 绑定 `NET`，企业/飞书域通过 `nameserver-policy` 走办公 DNS，兜底采用纯 IP DoH `fallback`（`1.1.1.1`/`8.8.8.8`）；配合本地 `cn-domain.mrs`、`cn-ip.mrs` 与 `geoip.metadb`/`geoip.dat` 实现高速防泄漏分流。
- **Windows Wintun TUN 全局接管与 `10820` 飞书纯内网专口**：TUN 固定 **`stack: gvisor` + `mtu: 1400` + `gso: false`**（原生兼容 WSL2 `mirrored` 模式并排除 `100.64.0.0/10` 等内网/CGNAT 网段），经 `gsudo` 静默提权拉起与清理；默认启用 `allow-lan: true`（`bind-address: "*"`，允许局域网与跨机访问 `17890` 主代理 / `17820` 办公备用 / `10820` 飞书纯内网专口；`19090` WebUI 保持仅监听 `127.0.0.1`），已全面替代原 `v2rayN`（`10808`）与 `ClashParty`。
- **独立运行 + `hi-runtime` 托管与 Fail-Open 逃生**：采用 `win_pinned` 策略仅运行在 Windows 宿主机（`${APPS_ROOT}/HiNetManager/`），支持 `hi-runtime` 统一管控（Windows 本地 + WSL2 `win-bridge` 遥控）与 `--direct` 脱离 `hi-runtime` 独立运行；`hi-duo-net` 保留 Fail-Open 逃生能力；配套自包含静态 WebUI（基于 `Zephyruso/zashboard`，默认监听 `127.0.0.1:19090/ui/`）。

## 从源码编译

### 环境要求

- Go 1.20 及以上版本（推荐 Go 1.27+）
- Node.js 18+、`make`、`git`

### 编译命令

```bash
# 编译 Linux amd64 版本 -> bin/HiNetManager
make hinet-linux

# 交叉编译 Windows amd64 版本 -> bin/HiNetManager.exe（进程名 HiNetManager.exe）
make hinet-windows
```

### 基础命令验证

```bash
./bin/HiNetManager -v
./bin/HiNetManager -h
```

## 外部规则与 3 层分流顺序

所有 DNS、TUN、企业域名、进程规则与自定义特调均集中在 **`hinet/hinet-rules.yaml`**（不写死在代码中）：

1. **不出互联网**：本机回环 → `192.168.0.0/16` 走 `🏠 本地局域网` → `10.0.0.0/8`、`172.16.0.0/12`、`office_processes`（`Feishu.exe`/`Lark.exe`/`HiChat.exe`）与 `office_domains` / `feishu_domains` 走 `🏢 办公内网`；`17820` 与 `10820` 专用端口经 `sub-rules` 走 `🏢 办公内网`；Windows TUN `route-exclude-address` 包含 `100.64.0.0/10`（CGNAT 专网段排除）。若检测到当前处于单网卡环境（无在线 `办公` 网卡），`gen-config.mjs` 自动优雅降级（跳过不存在的接口绑定与内网 DNS）。
2. **自定义特调**：`custom.direct` → `🌐 互联网直连`、`custom.proxy` → `🚀 海外代理`、`custom.office` → `🏢 办公内网`。
3. **上互联网**：`RULE-SET,cn-domain,🌐 互联网直连` + `RULE-SET,cn-ip,🌐 互联网直连,no-resolve`，其余流量 `MATCH` → `🚀 海外代理`（可在 WebUI 顶栏随时一键切换 `Rule` / `Global` / `Direct`）。

## 服务控制与 WebUI 启动

默认端口：WebUI/API `127.0.0.1:19090`、Mixed `17890`、Office 专用口 `17820`、飞书纯内网专口 `10820`。

```bash
# 1. 经 hi-runtime 服务接口统一管控（Windows 本地 & WSL2 win-bridge 通用）
node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" service start|stop|restart|status --name HiNetManager
node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" service reload HiNetManager --json
node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" service decide HiNetManager --json

# 2. 通过 hi-duo-net 统一入口（支持 doctor 全面体检与 update-rules 原子更新）
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hinet-service.mjs" start|stop|restart|status|reload|decide|doctor|update-rules [--direct]

# 3. Windows 宿主机直接调用独立控制器 hinet/hinet-ctl.mjs
node hinet/hinet-ctl.mjs start|stop|restart|status|reload|gen-config|doctor|update-rules --platform windows
```

- **WebUI 访问**：服务就绪后在 Windows 或 WSL2（`mirrored` 网络模式）浏览器打开 `http://127.0.0.1:19090/ui/` 即可进入管理界面。

## 重装与换机恢复

从零安装、非源码资产（`wintun.dll` / WebUI / 规则集）拉齐、凭据与 `hi-runtime` 恢复、常见坑速查及安全卸载回滚，请参见完整指南：[docs/REINSTALL.md](docs/REINSTALL.md)。

## 开源协议与致谢

- 本项目遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，完整协议文本见 [LICENSE](LICENSE)。
- 本项目基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 派生构建，保留上游全部版权声明，特此向 `MetaCubeX` 团队及所有上游贡献者致谢。
- 配套 WebUI 感谢 [Zephyruso/zashboard](https://github.com/Zephyruso/zashboard) 提供的开源前端实现。
