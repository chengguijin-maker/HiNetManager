# HyNet Manager

**HyNet Manager** 是基于开源项目 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 按 **GPL-3.0** 协议派生构建的多网络分流与 WebUI 管理工具。

## v1 第一阶段核心目标

- **原生适配 `hi-duo-net` 多网络分流**：支持办公网 / 公网双网卡环境下的智能出站绑定（如 WSL2 `eth0` / `eth1` 与 Windows `办公` / `NET` 网卡自动映射）。
- **企业域分流与办公专用出口**：内置飞书、信鸿、海信企业域分流规则与 `🏢 办公出口` / `🚀 节点选择` / `💬 飞书与办公协同` 策略组，并提供独立的办公专用代理端口（默认 `17820`）与混合代理端口（默认 `17890`）。
- **WebUI 形态管理**：配套自包含静态 WebUI（基于 `Zephyruso/zashboard`，默认监听 `127.0.0.1:19090/ui/`），支持内网离线使用、策略组切换、连接与规则实时观测。

## 从源码编译

### 环境要求

- Go 1.20 及以上版本（推荐 Go 1.27+）
- `make`、`git`

### 编译命令

```bash
# 编译 Linux amd64 版本 -> bin/hynet-manager
make hynet-linux

# 交叉编译 Windows amd64 版本 -> bin/hynet-manager-windows-amd64.exe
make hynet-windows
```

如需指定 Go 工具链与缓存目录，可在环境变量中设置 `PATH`、`GOPATH`、`GOMODCACHE` 与 `GOCACHE` 后执行上述命令。

### 基础命令验证

```bash
./bin/hynet-manager -v
./bin/hynet-manager -h
```

## 配置生成与 WebUI 启动

> 以下脚本位于 `hynet/` 目录（与配置文件配合使用）。

### 1. 生成运行配置

使用零依赖 Node.js 配置生成器 `hynet/gen-config.mjs` 生成配置文件：

```bash
# WSL2 环境示例
node hynet/gen-config.mjs --platform wsl --out hynet/runtime-wsl.yaml

# Windows 环境示例
node hynet/gen-config.mjs --platform windows --out hynet/runtime-windows.yaml
```

常用参数：

- `--platform wsl|windows`：指定目标平台与双网卡接口映射
- `--port-ctl`：RESTful API 与 WebUI 控制端口（默认 `127.0.0.1:19090`）
- `--port-mixed`：通用混合代理端口（默认 `17890`）
- `--port-office`：办公专用出口端口（默认 `17820`）
- `--ui-dir`：WebUI 静态资源目录
- `--secret`：API 访问密钥
- `--out`：输出 YAML 配置路径

### 2. 启动 WebUI 与内核

```bash
# 预检（不实际启动进程）
bash hynet/start-webui.sh --dry-run

# 启动 HyNet Manager 与 WebUI
bash hynet/start-webui.sh
```

启动后在浏览器访问 `http://127.0.0.1:19090/ui/` 即可进入管理界面。

## 开源协议与致谢

- 本项目遵循 **GNU General Public License v3.0 (GPL-3.0)** 开源协议，完整协议文本见 [LICENSE](LICENSE)。
- 本项目基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 派生构建，保留上游全部版权声明，特此向 `MetaCubeX` 团队及所有上游贡献者致谢。
- 配套 WebUI 感谢 [Zephyruso/zashboard](https://github.com/Zephyruso/zashboard) 提供的开源前端实现。
