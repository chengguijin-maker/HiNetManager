# HiNetManager v5 全功能 1-to-1 测试用例总矩阵与实测报告（M1–M8）

> **最后实测日期**：2026-12-29（WSL2 隔离临时目录 + 动态高位端口 + 禁用 TUN，零生产端口触碰）
> **配套全功能真机 E2E 套件**：[`hinet/tests/full-feature-e2e.test.mjs`](./full-feature-e2e.test.mjs)
> **全仓库后端测试体系**：`full-feature-e2e.test.mjs`（8 大真实 E2E 场景） + `v5-acceptance.test.mjs`（24 项） + `hinet-v2.test.mjs`（32 项） + `resilience.test.mjs`（12 项） + `chained-listeners.test.mjs`（1 项）= **77 条自动化用例**（另有 `hinet/hub-ui-next` 现代前端自动化测试由 `modern-ui` 独立覆盖）。

---

## 一、本次实测总览与真机数据面铁证

### 1.1 `full-feature-e2e.test.mjs` 实跑结果（2026-12-29）
执行命令：`node --test --test-reporter=spec hinet/tests/full-feature-e2e.test.mjs`

| 测试 ID | 测试场景 | 目标内核 | 实测结果 | 耗时 |
|---|---|---|---|---|
| `E2E-M4-01` | 真实双跳 Homeport 数据面实流（域名分流 + 自定义域名 + P2 `:10830` 专口 + `custom.direct` 逃生与办公 0 串流 + `/api/homeport/verify`） | **Linux `concord v0.1.1+3`** | **PASS** | 2,979 ms |
| `E2E-M4-02` | 真实双跳 Homeport 数据面实流（同等激励复测全链路 + 逃生与办公 0 串流 + `/api/homeport/verify`） | **Linux `mihomo` (`HiNetManager`)** | **PASS** | 6,019 ms |
| `E2E-M1..M8-Concord` | 全功能 Hub + 真实 Concord 生命周期（双 UI、SPA、回环写鉴权、Overview/Status/Schema、切节点、单节点与分组真实测速、凭证脱敏、Dry-Run 含真实 `tun.gso` warnings 隔离态、`POST /api/mode` 热切、Apply 热重载、`share_links`、快照与在线回滚、P1–P6 模拟、真实长连接踢断 `DELETE /api/connections/:id`、`/api/verify`） | **Linux `concord v0.1.1+3`** | **PASS** | 4,482 ms |
| `E2E-M7-03` | 离线灾难回滚（SIGKILL 强杀进程 + 损毁 `runtime-config.yaml` 后从 `last-known-good` 离线拉起） | **Linux `concord v0.1.1+3`** | **PASS** | 3,343 ms |
| `E2E-M8-03` | 真实双引擎热切换（双向 `dryRunOnly` 预检 → `Mihomo → Concord` 热切 → `Concord → Mihomo` 热切回，Hub 常驻不掉线） | **Mihomo ⇄ Concord** | **PASS** | 3,353 ms |
| `E2E-M8-04` | `hinet-ctl.mjs` 全套 CLI 子命令（`simulate`、`set-mode`、`set-profile`、`gen-config`、`snapshots`、`status`、`switch-engine --dry-run`）与救援脚本检查 | **CLI + Concord** | **PASS** | 1,962 ms |
| `E2E-M2-02` | 单网卡离线 fail-closed（办公出口 `reject` + 办公 DNS `rcode://refused`）与物理网卡防重名护栏（`NET`/`办公`） | **Config / Simulate** | **PASS** | 632 ms |
| `E2E-M6-03` | `POST /api/providers/refresh` 全桶分流（`type: 'rules' \| 'proxies' \| 'all'` 无交叉误刷） | **Hub + Mock Kernel** | **PASS** | 147 ms |
| **合计** | **8 / 8 全部通过（0 失败，exit 0，零残留进程与临时目录）** | **双内核实测** | **100% PASS** | **23.33 s** |

### 1.2 双跳 Homeport 真实数据面实流证据（`E2E-M4-01` & `E2E-M4-02`）
测试在进程内构建 3 个独立真实回环 TCP/HTTP 服务器（`mock-jump-http-proxy` → `mock-residential-http-proxy` → `mock-target`）与 1 个本地 UDP DNS 服务器（零外网拨号），对 **Linux `concord v0.1.1+3`** 与 **Linux `mihomo`** 分别注入相同流量，取得以下四重实流硬证据：
1. **第一跳证据（Core → Jump Proxy）**：访问 `http://claude.ai:<targetPort>/homeport-claude`、`http://app.my-res-bank.example:<targetPort>/homeport-custom` 及经 P2 专口 `:<10830+offset>` 访问任意域名时，`jumpServer` 真实收到 `CONNECT 127.0.0.1:<resPort>` 隧道请求（`jumpHits.length >= 1`），记录出站 TCP 本地端口集合 `jumpOutPorts`。
2. **第二跳证据（Jump Proxy → Residential Proxy + Auth）**：`resServer` 强制校验 `Proxy-Authorization: Basic`（凭证 `res-user:res-secret-2026`，错误即返 407），实证 `authOk === true` 且 `jumpOutPorts.has(req.socket.remotePort) === true`（TCP 源端口确证 100% 经由 Jump Proxy 转发，绝非 Core 直连住宅代理）。
3. **第三跳证据（Residential Proxy → Target）**：`targetServer` 收到真实 HTTP 200 请求，核实 `resOutPorts.has(req.socket.remotePort) === true` 且请求头携带住宅代理注入的 `X-Res-Hop: res-proxy-ok;from-jump=true`。
4. **防串流反证（逃生域 & 办公域 0 误入）**：
   - `direct-escape.example`（命中 P4 `custom.direct`）直达 `mock-target` 返回 200，`jumpHits.length === 0`、`resHits.length === 0`、`fromResPort === false`；
   - `escape.claude.ai`（`claude.ai` 子域但写入 `custom.direct`）实证 `resHits.length === 0`（绝不误入住宅出口）；
   - `tvjira.hisense.com`（P5 海信办公）与 `open.feishu.cn`（P5 飞书协同）直达 `mock-target` 返回 200，`jumpHits.length === 0`、`resHits.length === 0`、`fromResPort === false`。

---

## 二、8 大模块（M1–M8）逐功能 1-to-1 测试用例总表（共 52 项）

### M1：概览、壳层与双 UI 托管（6 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M1-01` | 现代 UI 优先托管 (`GET /`) | `hub-ui-next/dist/index.html` 已构建 | 请求 `GET /` | 返回 200 且内容严格等于 `hub-ui-next/dist/index.html` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-5.3`) | **PASS** |
| `M1-02` | 旧版 UI 回退 (`GET /?ui=legacy`) | Hub 启动 | 请求 `GET /?ui=legacy` | 返回 200 且内容严格等于 `hub-ui/index.html` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-5.3`) | **PASS** |
| `M1-03` | SPA 路由回退与静态防穿越 | Hub 启动 | 请求 `/homeport`、`/assets/..%2f..%2fpackage.json`、`/..%2f..%2fetc/passwd` | 无扩展名 SPA 返 200；越界带扩展名资源返 404；绝不泄露 `/etc/passwd` 内容 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`) | **PASS** |
| `M1-04` | 回环写鉴权（CSRF/跨源防护） | Hub 启动 | 带 `Origin: https://evil.example.com` 发 `POST /api/simulate` | 返回 HTTP 403 拒绝写操作，GET 放行 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `hinet-v2.test.mjs` | **PASS** |
| `M1-05` | 概览与状态聚合 (`/api/overview`, `/api/status`) | 真实 Concord 运行 | 请求 `GET /api/overview` 与 `/api/status` | 返回真实非 0 `runtimeDnsSummary.policyCount`、`engine: 'concord'`、`availableEngines`、`kernelReachable: true`、`kernel.version` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-2.1`) | **PASS** |
| `M1-06` | Schema 元数据接口 (`/api/schema`) | Hub 启动 | 请求 `GET /api/schema` | 返回 200，含完整接管模式/场景/P1–P6 说明，且 `dns.enhanced_mode` 标明锁定 `redir-host` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-2.6`) | **PASS** |

### M2：接管模式、分流场景、双网卡与 Strong Host 护栏（7 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M2-01` | 接管模式与分流场景热切 (`POST /api/mode`) | 真实 Concord + Hub 运行 | 发 `POST /api/mode` 切 `system_proxy`+`cn_anti_gfw`，再切回 `port_only`+`company_direct` | 两次均返回 `ok: true`，磁盘 `hinet-rules.yaml` 与运行期配置同步更新 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`) | **PASS** |
| `M2-02` | 三种接管模式配置生成 (`tun`/`system_proxy`/`port_only`) | 隔离规则文件 | 分别调用 `generateConfig` | `tun` 开启 TUN、`system_proxy`/`port_only` 禁 TUN；`forceDisableTun` 强制覆写关闭 | `hinet-v2.test.mjs` | **PASS** |
| `M2-03` | 单网卡离线 fail-closed 护栏 | `degradedSingleNic: true` | 生成配置并模拟 `tvjira.hisense.com` | `🏢 办公内网` 退化为 `type: reject`，办公 DNS 为 `rcode://refused`，模拟结果 `REJECT` | `full-feature-e2e.test.mjs` (`E2E-M2-02`), `hinet-v2.test.mjs` | **PASS** |
| `M2-04` | 物理网卡防重名护栏 (`NET`/`办公`) | 配置 `dialer_proxy: 'NET'` / `'办公'` | 调用 `generateConfig` | 抛出重名冲突错误，防 Concord `dialer.knows()` 抢占网卡 DNS | `full-feature-e2e.test.mjs` (`E2E-M2-02`), `v5-acceptance.test.mjs` (`AC-4.4`) | **PASS** |
| `M2-05` | TUN 防 ICMP 自环与 MTU 边界校验 | `mergeEditableRules` | 校验 `disable_icmp_forwarding` 默认保留，非法 MTU (`<1200`/`>1500`) 拦截 | 合法 `1200..1500` 通过，非法抛错，`disable_icmp_forwarding` 不因浅合并丢失 | `hinet-v2.test.mjs` | **PASS** |
| `M2-06` | `listen_host` 监听地址收紧覆写 | 设置 `listen_host: 127.0.0.1` | 调用 `generateConfig` | `bind-address` 与各 listener 监听地址被收紧为 `127.0.0.1` | `hinet-v2.test.mjs` | **PASS** |
| `M2-07` | Windows TUN 网卡识别与 Strong Host 检查 | 单元测试桩 | 验证 `isExpectedWinTunAdapter` 与系统代理参数格式 | 精准识别 Meta/Concord Wintun 适配器，`sysproxy-cmd` 参数正确 | `hinet-v2.test.mjs`, `v5-acceptance.test.mjs` | **PASS** |

### M3：策略组、节点切换与测速（4 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M3-01` | 策略组节点切换 (`PUT /api/proxies/:group`) | 真实 Concord 运行 | 向 `🪜 住宅前置跳板` 切 `JUMP-JP-02` 后直查内核 `/proxies` | 返回 200 且内核 `now === 'JUMP-JP-02'` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`) | **PASS** |
| `M3-02` | 单节点真实延迟测速 (`POST /api/proxies/delay` `name`) | 真实 Concord + 本地 `/generate_204` | 发 `{ name: 'JUMP-HK-01', url: local204 }` | 返回 `ok: true` 且延迟为非负整数（实测 28ms 内完成） | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`) | **PASS** |
| `M3-03` | 分组并发真实延迟测速 (`POST /api/proxies/delay` `group`) | 真实 Concord + 本地 `/generate_204` | 发 `{ group: '🪜 住宅前置跳板', url: local204 }` | 返回 `ok: true` 与延迟映射表（实测 36ms 内完成） | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`) | **PASS** |
| `M3-04` | 大分组测速超时预算 ≥ 30000ms | Mock 内核延迟 4.8s（超旧 4.5s 预算） | 发 `{ group, timeout: 1500 }` 并核查源码下限 | HTTP 200 稳定返回不 AbortError，源码预算 ≥ 30000ms | `v5-acceptance.test.mjs` (`AC-2.5`) | **PASS** |

### M4：Homeport 链式住宅代理（9 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M4-01` | 配置字段向后兼容与非法协议拦截 | 旧版无 `homeport` 规则 & 非法 `protocol: ftp` | 调用 `loadRulesFile` | 旧配置补全 13 项默认值；非法协议抛错 | `v5-acceptance.test.mjs` (`AC-1.1`, `AC-1.2`) | **PASS** |
| `M4-02` | 跳板组与静态住宅节点生成 (`socks5`/`http`) | `homeport.enabled: true/false` | 调用 `generateConfig` | 生成 `🪜 住宅前置跳板`（无直连/无自身循环）与 `🏠 静态住宅出口`（`dialer-proxy` 且无 `interface-name`）；禁用时零注入 | `v5-acceptance.test.mjs` (`AC-3.1`) | **PASS** |
| `M4-03` | 分流层级顺序、零 `IP-ASN` 与 P2 `:10830` 专口 | `homeport.local_port: 10830` + `portOffset: 10000` | 检查 `cfg.rules` 与 `cfg.listeners` | 住宅规则严格位于 P5 办公/飞书之后、`gfw`/`cn-domain` 之前；零 `IP-ASN`；生成 `homeport-10830`（端口 `20830`）锁定住宅出口 | `v5-acceptance.test.mjs` (`AC-3.2`) | **PASS** |
| `M4-04` | `force_doh: true` 防 DNS 地区错位 | `company_direct` + `force_doh: true` | 检查 `dns['nameserver-policy']` | 已选住宅域与 `custom_domains` 走无污染 DoH；办公/飞书域 DNS 不受影响 | `v5-acceptance.test.mjs` (`AC-3.3`) | **PASS** |
| `M4-05` | 真实 Concord 双跳数据面实流（域名 + 自定义域 + `:10830`） | 真实 Linux Concord + 3 段本地代理桩 | 经 `:mixedPort` 与 `:homeportPort` 实发 HTTP 请求 | 实证穿过 `Core → Jump → Residential(Basic Auth) → Target`（TCP 源端口与 `X-Res-Hop` 双重铁证） | `full-feature-e2e.test.mjs` (`E2E-M4-01`) | **PASS** |
| `M4-06` | 真实 Mihomo 双跳数据面实流（同等激励） | 真实 Linux Mihomo + 3 段本地代理桩 | 经 `:mixedPort` 与 `:homeportPort` 实发 HTTP 请求 | 实证穿过 `Core → Jump → Residential(Basic Auth) → Target` | `full-feature-e2e.test.mjs` (`E2E-M4-02`) | **PASS** |
| `M4-07` | 逃生域名与办公域防串流实流反证 | 真实 Concord & Mihomo | 请求 `direct-escape.example`、`escape.claude.ai`、`tvjira.hisense.com`、`open.feishu.cn` | `resHits === 0`（绝不误入住宅出口）；直连/办公域直达 Target 返回 200（注：发现子域 DNS 边界 `BUG-02`） | `full-feature-e2e.test.mjs` (`E2E-M4-01`, `E2E-M4-02`) | **PASS**（含 `BUG-02` 观察） |
| `M4-08` | 住宅密码脱敏与留空不覆盖 | 已设密码的 `homeport` | `GET /api/config` + `mergeEditableRules` 传 `password: ''` + 真实 Apply | API 绝不含明文，返 `hasPassword: true`/`passwordMasked`；留空不覆盖旧密码 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-3.5`) | **PASS** |
| `M4-09` | 一键核验接口 (`POST /api/homeport/verify`) | 真实 Concord/Mihomo 已加载或未启用 | 请求 `POST /api/homeport/verify` | 返回 `{ ok, enabled, durationMs, checks }`，已启用真实内核 4 项核验全绿 | `full-feature-e2e.test.mjs` (`E2E-M4-01`, `E2E-M4-02`), `v5-acceptance.test.mjs` (`AC-3.6`) | **PASS** |

### M5：P1–P6 分流管道、P2 专口、DNS 与 Sniffer（6 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M5-01` | P1–P6 优先级模拟推演 (`POST /api/simulate`) | 真实 Hub + Homeport 启用 | 逐层模拟 TUN 排除网段、`:10820`/`:10830`、进程白名单、NCSI/`custom.*`、办公/飞书/住宅/国内/GFW/MATCH | 6 层命中顺序与出口组、接口、DNS 上游 100% 精确 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-3.4`), `hinet-v2.test.mjs` | **PASS** |
| `M5-02` | P2 应用专口与链式监听生成 | `app_listeners` 含 `:10820` 等 | 生成配置并检查 `listeners`/`sub-rules` | 专口保留 loopback 放行并锁定目标出口；端口重复校验拦截 | `hinet-v2.test.mjs`, `chained-listeners.test.mjs` | **PASS** |
| `M5-03` | P3 进程白名单与按需 `find-process-mode` | 空列表 vs 非空进程列表 | 生成配置 | 进程列表为空自动 `find-process-mode: off`，非空为 `strict` | `hinet-v2.test.mjs` | **PASS** |
| `M5-04` | `dns.enhanced_mode` 锁定 `redir-host` | 输入 `fake-ip` 尝试保存 | `loadRulesFile`/`mergeEditableRules`/`generateConfig` | 始终归一化为 `redir-host`，绝不透传 `fake-ip` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-2.6`) | **PASS** |
| `M5-05` | 移除 `direct-nameserver` 与 Sniffer `skip-domain` | 标准配置 | 生成配置 | 不存在 `direct-nameserver`；`sniffer['skip-domain']` 必含 `Mijia Cloud` 与 NCSI 域 | `hinet-v2.test.mjs` | **PASS** |
| `M5-06` | 局部配置编辑保留未改动字段 | `mergeEditableRules` + 真实 Apply | 仅 patch `profile_mode` 与 `custom` | 原 `tun`/`dns`/`sniffer`/`homeport.password`/`subscriptions` 完整保留 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `hinet-v2.test.mjs` | **PASS** |

### M6：订阅源、单链接与凭据管理（5 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M6-01` | 凭据只读元数据枚举 (`GET /api/credentials/list`) | Hub 启动 | 请求 `GET /api/credentials/list` | 返回 200 数组，零明文 `secret`/`password`/`token`/`value` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-5.1`) | **PASS** |
| `M6-02` | 订阅 URL 脱敏与 `interval >= 60` 校验 | 含 URL 订阅 | `GET /api/config` 与 `mergeEditableRules` | 客户端不返回明文 `url`（返 `urlMasked`/`hasUrl`）；`interval < 60` 报错 | `hinet-v2.test.mjs` | **PASS** |
| `M6-03` | 订阅 `filter`/`exclude_filter` Rust 正则校验 | 传入 `(?n)HK\|JP`、`(?!剩余)`、`(?i)香港\|日本` | `mergeEditableRules` / `POST /api/config/dry-run` | 不兼容语法被报错拦截，合法 Rust 正则正常放行 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-4.5`) | **PASS** |
| `M6-04` | `share_links` 单链接导入真核加载 | 真实 Concord 运行 | Apply 写入 `http://127.0.0.1:<port>#SHARE-LOCAL-01` | 生成 `providers/share-links.txt` 且 Concord `/providers/proxies` 成功加载 `share-links` | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`) | **PASS** |
| `M6-05` | 规则/代理刷新精准分流 (`POST /api/providers/refresh`) | 真实 Concord & Mock Kernel | 分别传 `type: 'rules'`、`'proxies'`、`'all'`、`'invalid'` | `rules` 仅调 `PUT /providers/rules/:name`，`proxies` 仅调 `PUT /providers/proxies/:name`，`all` 两者皆刷，非法 type 返 400 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`, `E2E-M6-03`), `v5-acceptance.test.mjs` (`AC-2.2`) | **PASS** |

### M7：安全变更流水线、Dry-Run、快照与死人开关回滚（6 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M7-01` | 真实 Concord 两级 Dry-Run 与 JSON `warnings` 隔离态 | 真实 Concord v0.1.1+3 | `POST /api/config/dry-run`（含 `takeover_mode: 'tun'` 触发 `tun.gso` info 告警）+ Mock 校验 error exit 1 | `warnings` 隔离数组透传且 `ok: true` 不误判失败；`diff` 返回变更字段；非法配置/退出码 1 精准拦截 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-4.3`) | **PASS** |
| `M7-02` | Concord 路径收敛防逃逸（废弃 `SAFE_PATHS`） | `engine: 'concord'` | 正常目录与越界目录调用 `generateConfig` | 全部 provider/rule/ui 路径收敛在 `dataDir` 内无 `..` 穿越，越界路径被拦截报错 | `v5-acceptance.test.mjs` (`AC-4.1`) | **PASS** |
| `M7-03` | 原子热重载 + 配置写锁并发串行化 | 真实 Concord & Mihomo | `POST /api/config/apply` + `withConfigLock` 并发压测 | `PUT /configs?force=true` 热生效 + 死人开关探活通过；僵锁自愈；无 `.tmp` 残留 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `resilience.test.mjs` (Case 3) | **PASS** |
| `M7-04` | 快照管理与在线回滚 (`GET /api/snapshots`, `POST /api/snapshots/rollback`) | 真实 Concord Apply 后 | 查快照列表并回滚至前序快照 | 恢复原 `hinet-rules.yaml`（如 `profile_mode` 回到 `company_direct`）并热重载生效 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `hinet-v2.test.mjs` | **PASS** |
| `M7-05` | 死人开关失败自动回滚（`verifyKernelPostApply`） | Mock & 真实 Mihomo | 模拟热重载后端口/TUN 校验失败 | 自动从 LKG 回退并复验恢复，报告 `autoRolledBack: true` | `resilience.test.mjs` (Case 4, Case 11) | **PASS** |
| `M7-06` | 离线灾难回滚 (`cmdRollback --offline`) | 真实 Concord & Mihomo | `SIGKILL` 强杀核心并破坏 `runtime-config.yaml`，执行离线回滚 | 不依赖控制 API，先离线校验 LKG 再拉起新进程，控制口 `/version` 恢复 200 | `full-feature-e2e.test.mjs` (`E2E-M7-03`), `resilience.test.mjs` (Case 5) | **PASS** |

### M8：诊断、88 用例验收、连接审计、双引擎切换、CLI 与救援（6 项）
| 用例 ID | 覆盖功能点 | 前置条件 | 实测步骤 | 预期断言 | 对应自动化测试 | 实测状态 |
|---|---|---|---|---|---|---|
| `M8-01` | 活跃连接审计 (`limit`/`displayedCount`) 与真踢断单连接 (`DELETE /api/connections/:id`) | 真实 Concord + 客户端 `/hold` 长连接 | 查询 `?limit=5` 捕获长连接 ID 后发 `DELETE /api/connections/:id` | 返回 `activeCount`/`displayedCount`/`limit` 精确；客户端真实收到连接关闭信号 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-2.4`) | **PASS** |
| `M8-02` | 路由验收套件 (`POST /api/verify`) | 标准规则 & 故意破坏规则 | 调用 `POST /api/verify` `{ live: false }` | 返回整数 `durationMs >= 0`；标准配置 76+ 离线用例全通过 `failures: []`；失败时返回结构化 `failures` 明细 | `full-feature-e2e.test.mjs` (`E2E-M1..M8-Concord`), `v5-acceptance.test.mjs` (`AC-2.3`) | **PASS** |
| `M8-03` | `geoip.metadb` 规则更新与 Doctor 巡检 | `engine: 'concord'` | Mock `cmdUpdateRules` + 删/补 `geoip.metadb` 跑 `cmdDoctor` | `update-rules` 纳管 `geoip.metadb`；缺失时 `doctor.issues` 明确告警，补齐后消除 | `v5-acceptance.test.mjs` (`AC-4.2`) | **PASS** |
| `M8-04` | 双引擎双向预检与真实热切换 (`POST /api/engine`) | 真实 Mihomo + Concord 二进制 | `dryRunOnly: true`（不改盘）→ 热切 `Mihomo → Concord` → 热切回 `Mihomo` | 两次热切均成功，版本在 `0.1.1` 与 `mihomo` 间真实切换，PID 更新，Hub 常驻不掉线 | `full-feature-e2e.test.mjs` (`E2E-M8-03`), `v5-acceptance.test.mjs` (`AC-5.2`) | **PASS** |
| `M8-05` | `hinet-ctl.mjs` 全套 CLI 契约 | 隔离 `--data-dir` + 高位 `--port-offset` | 依次执行 `simulate`、`set-mode`、`set-profile`、`gen-config`、`snapshots`、`status`、`switch-engine --dry-run` | 全部退出码 0、输出合法 JSON、`dry-run` 不改原配置 | `full-feature-e2e.test.mjs` (`E2E-M8-04`), `v5-acceptance.test.mjs` (`AC-2.7`) | **PASS** |
| `M8-06` | 网络网卡枚举 (`/api/network/adapters`) 与离线救援脚本 (`rescue.cmd`/`start.cmd`) | WSL/Windows 环境 | 检查 `/api/network/adapters` 与 `rescue.cmd`/`start.cmd` | 契约正常（注：WSL2 `rtnl_lock` 死锁场景暴露 `BUG-01`；救援脚本暴露 `BUG-03`） | `full-feature-e2e.test.mjs` (`E2E-M8-04`), `v5-acceptance.test.mjs` (`AC-5.1`), `resilience.test.mjs` (Case 8) | **PASS**（附 `BUG-01`/`BUG-03`） |

---

## 三、本次真实端到端实测发现的业务缺陷与边界清单

以下问题均在真实运行态实测中复现，已提供精确文件行号与复现路径，供 `@coordinator` 评估是否派 `@backend-eng` 修复：

### `BUG-01` [P1] Linux/WSL 下 `GET /api/network/adapters` 直接调用 `os.networkInterfaces()` 易因 WSL2 `rtnl_lock` 阻塞导致整个 Hub 主线程不可中断卡死（`D` 态）
- **文件位置**：`hinet/hub-server.mjs:251-285`（具体在 `:264` `const ifaces = os.networkInterfaces() || {};`）。
- **复现路径**：
  1. 在 WSL2 mirrored 模式下，当宿主机 TUN 切换或并发 netlink 触发 WSL2 内核 `rtnl_lock` 阻塞时（本次实测现场观测到 `ss`、`mijiaAPI`、`npm` 等进程已陷入不可中断 `D` 态 `rtnl_dumpit`/`rtnetlink_rcv_msg`）；
  2. 对 WSL 侧 Hub 发起 `GET /api/network/adapters`（当 `genOpts.platform === 'wsl'` 或 Windows PowerShell 探测超时返回空时落入 `:264`）；
  3. Node 主线程同步执行 `os.networkInterfaces()`（glibc `getifaddrs()` → `AF_NETLINK`），整个 Hub 进程立即进入不可中断 `D` 态挂死，`AbortSignal.timeout` 与 `SIGTERM` 均无法退出；而同期读取 `/proc/net/dev` 在 10ms 内即返回。
- **修复建议**：Linux/WSL 环境下优先解析 `/proc/net/dev` 与 `/sys/class/net/<iface>/operstate`（零 netlink 依赖、纯 procfs/sysfs），绝不在 Hub 主事件循环同步调用无超时保护的 `os.networkInterfaces()`。

### `BUG-02` [P2] `homeport.force_doh: true` 时，`custom.direct` 逃生子域名未被 `dns['nameserver-policy']` 覆盖回 `publicDns`
- **文件位置**：`hinet/core/config.mjs:679-705`（`buildRulesAndDnsSection`）。
- **复现路径**：
  1. 启用 `homeport`（`groups: ['claude']`, `force_doh: true`），同时将 `escape.claude.ai` 加入 P4 `custom.direct`；
  2. 在 `E2E-M4-01`（Concord）和 `E2E-M4-02`（Mihomo）真流测试中，`escape.claude.ai` 数据面确实命中 P4 `🌐 互联网直连`（`resHits === 0`，绝不误入住宅出口）；
  3. 但 DNS 解析阶段由于 `nameserver-policy` 中存在 `+.claude.ai -> DoH#🪜 住宅前置跳板` 而没有 `+.escape.claude.ai -> publicDns`，导致该直连逃生域名仍经代理 DoH 解析（在本地无公网 Mock DNS 环境下触发 502）。
- **修复建议**：在 `config.mjs:698-705` 构造 `nameserver-policy` 时，将 `rulesCfg.custom.direct` 中的域名条目写入 `publicDns`（优先级高于 `homeportDomains`），使 P4 直连逃生在数据面与 DNS 解析面保持 100% 一致。

### `BUG-03` [P2] 离线应急脚本与桌面壳部分检查仍硬编码 `HiNetManager.exe`（交叉核实 `#39`）
- **文件位置**：`hinet/start.cmd:27`、`hinet/rescue.cmd:222`、`desktop/rescue_windows.go:49`、`desktop/state.go:313`。
- **影响**：生产切至 `concord.exe` 后，无 Node 应急脚本与托盘离线清理在存活探测/进程清理路径上可能漏认 `concord.exe`。
- **修复建议**：上述 4 处统一按双引擎兼容同时识别 `concord.exe` 与 `HiNetManager.exe`。
