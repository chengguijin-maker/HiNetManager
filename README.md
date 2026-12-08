# HyNet Manager

**HyNet Manager** 是基于开源项目 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 按 **GPL-3.0** 协议派生构建的多网络分流与 WebUI 管理工具。

## v1 核心目标

- **原生适配 `hi-duo-net` 多网络分流**：支持办公网 / 公网双网卡环境下的智能出站绑定（如 WSL2 `eth0` / `eth1` 与 Windows `办公` / `NET` 网卡自动映射）。
- **外部化规则配置与 4 桶极简分流模型**：DNS、企业域名与自定义特调全部抽离至 `hynet/hynet-rules.yaml`；订阅仅提取代理节点并自动绑定公网网卡，配合精简策略组（`🚀 海外代理` / `🏢 办公出口`）与办公专用口（默认 `17820`）实现清晰可控的分流。
- **纯 Node 独立服务控制与 WebUI 管理**：采用 **`win_pinned`** 架构（仅运行在 Windows 宿主环境 `${APPS_ROOT}/hynet-manager/`），支持通过 `hi-runtime` 服务接口（Windows 本地 + WSL2 `win-bridge` 遥控）或零外部依赖的 `hynet/hynet-ctl.mjs` 独立完成配置生成、离线校验、启停与无中断热重载；配套自包含静态 WebUI（基于 `Zephyruso/zashboard`，默认监听 `127.0.0.1:19090/ui/`，WSL2 可经 `mirrored` 回环直访），支持内网离线使用与 `Rule` / `Global` / `Direct` 模式一键切换。

## 从源码编译

### 环境要求

- Go 1.20 及以上版本（推荐 Go 1.27+）
- Node.js 18+、`make`、`git`

### 编译命令

```bash
# 编译 Linux amd64 版本 -> bin/hynet-manager
make hynet-linux

# 交叉编译 Windows amd64 版本 -> bin/hynet-manager.exe（进程名 hynet-manager.exe）
make hynet-windows
```

如需指定 Go 工具链与缓存目录，可在环境变量中设置 `PATH`、`GOPATH`、`GOMODCACHE` 与 `GOCACHE` 后执行上述命令。

### 基础命令验证

```bash
./bin/hynet-manager -v
./bin/hynet-manager -h
```

## 外部规则与 4 桶分流模型

### 1. 外部规则文件：`hynet/hynet-rules.yaml`

所有 DNS 默认项、企业域名与自定义特调规则均集中在 `hynet/hynet-rules.yaml`（不写死在代码中）：

- `dns`：配置 `enhanced_mode`、`listen`（默认 `127.0.0.1:15353`）与 `public_nameservers`
- `office_domains`：海信企业内网与认证域名（如 `hisense.com`、`hisense.ad`、`hmct.com`、`sso360.cn`）
- `feishu_domains`：飞书及字节协同相关域名
- `custom`：唯一自定义特调区（`direct` / `proxy` / `office`），支持域名或 CIDR 网段

### 2. 4 桶极简分流顺序

由 `hynet/gen-config.mjs` 根据 `hynet/hynet-rules.yaml` 生成运行配置（无敏感信息示例见 `hynet/config.example.yaml`）：

1. **本机与局域网**：`localhost`、`127.0.0.0/8`、`::1/128` → `🔁 本机回环`；`10.0.0.0/8`、`172.16.0.0/12` → `🏢 办公直连`；`192.168.0.0/16` → `🌐 国内直连`。
2. **办公与飞书专用出口**：`office_domains` 与 `feishu_domains` → `🏢 办公出口`；同时专用端口 `office-mixed`（默认 `17820`）经 `sub-rules` 全部走 `🏢 办公出口`。
3. **自定义特调项**：`custom.direct` → `🌐 国内直连`、`custom.proxy` → `🚀 海外代理`、`custom.office` → `🏢 办公出口`。
4. **绕过大陆 IP + 全局兜底**：通过本地缓存规则集 `cn-ip.mrs`（`RULE-SET,cn-ip,🌐 国内直连,no-resolve`）绕过大陆 IP，其余流量 `MATCH` → `🚀 海外代理`；可在 WebUI 顶栏随时一键切换 `Rule` / `Global` / `Direct`。

> 订阅接入：传入 `--sub-cred <cred-id>` 或 `--sub-file <path>` 时，`gen-config.mjs` 仅提取上游订阅的 `proxies` 节点并为每个远端节点自动绑定公网网卡 `interface-name`，丢弃机场冗长的分组与规则。

## 服务控制与 WebUI 启动

HyNet Manager 采用 **`win_pinned`** 策略（仅运行在 Windows 宿主机，默认端口：WebUI/API `127.0.0.1:19090`、Mixed `17890`、Office 专用口 `17820`），推荐经 `hi-runtime` 服务接口或 `hi-duo-net` 统一控制（Windows 本地直连，WSL2 侧自动经 `win-bridge` 遥控）：

```bash
# 1. 经 hi-runtime 服务接口统一管控（Windows 本地 & WSL2 win-bridge 通用）
node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" service start|stop|restart|status --name hynet-manager
node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" service reload hynet-manager --json
node "${AGENTS_ROOT}/skills/common/hi-runtime/bin/hi-tool.mjs" service decide hynet-manager --json

# 2. 或通过 hi-duo-net 统一入口（默认走 hi-runtime，Windows 侧 --direct 可脱离 hi-runtime 独立运行）
node "${AGENTS_ROOT}/skills/hi-duo-net/scripts/hynet-service.mjs" start|stop|restart|status|reload|decide [--direct]
```

Windows 宿主机也可在 `hynet/`（或部署目录 `${APPS_ROOT}/hynet-manager/`）下直接运行独立控制器 `hynet/hynet-ctl.mjs`：

```bash
# 生成并离线校验配置，后台启动服务并等待就绪（--platform windows）
node hynet/hynet-ctl.mjs start --platform windows

# 查看进程存活、API 与 WebUI 状态
node hynet/hynet-ctl.mjs status --platform windows

# 修改 hynet/hynet-rules.yaml 后离线校验并热重载（保持原 PID 不变）
node hynet/hynet-ctl.mjs reload --platform windows

# 重启 / 停止服务 / 仅校验配置
node hynet/hynet-ctl.mjs restart --platform windows
node hynet/hynet-ctl.mjs stop --platform windows
node hynet/hynet-ctl.mjs gen-config --platform windows
```

- **外层托管支持**：`start --foreground --platform windows` 支持前台直跑模式，供 Windows 侧 `hi-runtime` 直接托管保活；HyNet Manager 自身不依赖外层调度器，可完全独立运行。
- **WebUI 访问**：服务就绪后在 Windows 或 WSL2（`mirrored` 网络模式）浏览器打开 `http://127.0.0.1:19090/ui/` 即可进入管理界面。

## 开源协议与致谢

- 本项目遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，完整协议文本见 [LICENSE](LICENSE)。
- 本项目基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 派生构建，保留上游全部版权声明，特此向 `MetaCubeX` 团队及所有上游贡献者致谢。
- 配套 WebUI 感谢 [Zephyruso/zashboard](https://github.com/Zephyruso/zashboard) 提供的开源前端实现。
