# HiNetManager v5 完整验收矩阵（路线 B：Concord 双引擎 + Homeport 链式住宅 + 现代 Web UI）

> 本文档与自动化验收套件 [`v5-acceptance.test.mjs`](./v5-acceptance.test.mjs) 一一对应，覆盖路线 B 全部 5 大锁定契约、8 项现网历史 Bug 回归、Homeport 链式住宅代理闭环、Concord 新内核适配与安全护栏，以及现代 Web UI 托管。
> 所有自动化测试均在临时隔离目录（`os.tmpdir()`）与动态回环端口（`port: 0`）运行，绝不触碰线上生产配置、Windows 生产端口（`19090/19091/17890/17820/10820`）或真实订阅凭据。

---

## 一、锁定契约基线

### 1.1 `hinet-rules.yaml` 向后兼容扩展字段
- `engine`: `'mihomo' | 'concord'`，默认 `'mihomo'`。
- `homeport`:
  ```yaml
  homeport:
    enabled: false
    protocol: socks5          # socks5 | http
    server: ""
    port: 0
    cred_id: ""
    username: ""
    password: ""
    dialer_proxy: "🪜 住宅前置跳板"
    groups:
      - claude
      - risk
      - captcha
      - pay
      - google
      - ipcheck
    custom_domains: []
    local_port: null          # 例如 10830，启用时自动生成 P2 专口 homeport-10830
    block_anthropic_ipv6: true
    force_doh: true
  ```

### 1.2 验收分级与执行命令
- **自动化单元测试与集成验收（WSL2 离线/隔离）**：
  ```bash
  node --test hinet/tests/v5-acceptance.test.mjs
  ```
- **存量回归门禁（禁止回退）**：
  ```bash
  node --test hinet/tests/hinet-v2.test.mjs hinet/tests/resilience.test.mjs
  ```
- **全量 WSL 验收（切换默认前必须全绿）**：
  ```bash
  node --test hinet/tests/hinet-v2.test.mjs hinet/tests/resilience.test.mjs hinet/tests/v5-acceptance.test.mjs
  ```

---

## 二、完整验收矩阵（23 项自动化用例 + 存量回归）

### 模块 1：配置字段向后兼容扩展（AC-1）
| 用例编号 | 验收项 | 覆盖模块 | 核心断言与通过标准 |
|---|---|---|---|
| `AC-1.1` | 缺省向后兼容加载 | `core/config.mjs` (`loadRulesFile`) | 旧版无 `engine`/`homeport` 规则文件正常解析；默认 `engine === 'mihomo'`，默认 `homeport` 包含全部 13 个字段且默认值完全匹配锁定契约。 |
| `AC-1.2` | 显式解析与非法值拦截 | `core/config.mjs` (`loadRulesFile`) | 显式 `engine: 'concord'`、`homeport.protocol: 'http'` 与自定义字段正确解析；非法 `engine` 或非法 `homeport.protocol` 必须抛出校验错误。 |

### 模块 2：8 项现网历史 Bug & CLI 契约回归（AC-2）
| 用例编号 | 验收项 | 覆盖模块 | 核心断言与通过标准 |
|---|---|---|---|
| `AC-2.1` | DNS `policyCount` 真实非 0 | `hub-server.mjs` (`GET /api/overview`) | `runtimeDnsSummary.policyCount` 返回真实正整数，并与运行期 `runtime-config.yaml` 中 `dns['nameserver-policy']` 键数量精确一致。 |
| `AC-2.2` | 规则集刷新精准分流 | `hub-server.mjs` (`POST /api/providers/refresh`) | 传 `{ type: 'rules' }` 或 `{ type: 'rules', id: 'gfw' }` 时调用内核 `PUT /providers/rules/:name`，绝不误调 `PUT /providers/proxies/:name`；传 `{ type: 'proxies' }` 或默认时调用 `PUT /providers/proxies/:name`。 |
| `AC-2.3` | 验收接口 `durationMs` 与 `failures` 明细 | `hub-server.mjs` (`POST /api/verify`) | 返回整数 `durationMs >= 0` 与 `failures` 数组；全通过时 `failures` 为空数组，触发离线用例失败时 `ok === false` 且 `failures` 包含具体失败条目。 |
| `AC-2.4` | 连接数 `limit` / `displayedCount` 与单条断连 | `hub-server.mjs` (`GET /api/connections/summary`, `DELETE /api/connections/:id`) | 25 条活跃连接下请求 `?limit=10` 返回 `activeCount === 25`、`displayedCount === 10`、`connections.length === 10`；`DELETE /api/connections/:id` 正确转发 `DELETE /connections/:id` 到内核并返回 `ok: true`。 |
| `AC-2.5` | 分组测速超时预算 ≥ 30000ms | `hub-server.mjs` (`POST /api/proxies/delay`) | 面对 4.8s 慢响应的 mock 分组测速（超过旧预算 `1500+3000=4500ms`）稳定返回 HTTP 200；源码中分组测速超时下限 ≥ 30000ms，防 Concord 10 并发大组超时。 |
| `AC-2.6` | `dns.enhanced_mode` 锁定 `redir-host` | `schema.mjs`, `core/config.mjs`, `hub-server.mjs` | `HINET_SCHEMA.fieldHints['dns.enhanced_mode']` 标明只读/锁定 `redir-host`；`loadRulesFile`/`mergeEditableRules`/`generateConfig` 杜绝 `fake-ip` 静默透传。 |
| `AC-2.7` | `hinet-ctl.mjs` 补齐 3 项 CLI 契约 | `hinet-ctl.mjs` | `--help` 包含 `set-mode`/`set-profile`/`simulate`；`simulate --domain ... --rules <tmp> --json` 退出码 0 返回合法 JSON；`set-mode`/`set-profile` 正确识别子命令并对非法值返回校验错误（非 `未知子命令`）。 |

### 模块 3：Homeport 链式住宅代理闭环（AC-3）
| 用例编号 | 验收项 | 覆盖模块 | 核心断言与通过标准 |
|---|---|---|---|
| `AC-3.1` | 链式节点与前置跳板组生成 | `core/config.mjs` (`generateConfig`) | 启用时生成 `🪜 住宅前置跳板`（`select`，默认首项 `⚡ 自动测速`，不含 `🌐 互联网直连` 与 `🏠 静态住宅出口`）与 `🏠 静态住宅出口`（支持 `socks5`/`http`，`dialer-proxy` 指向 `homeport.dialer_proxy`，不叠加 `interface-name`）；禁用时零注入。 |
| `AC-3.2` | 规则分层顺序、防误伤、零 `IP-ASN` 与 `:10830` 专口 | `core/config.mjs` (`generateConfig`) | 住宅规则位于 P5 `hisense.com`/`feishu.cn` 之后、`gfw`/`cn-domain`/`MATCH` 之前；`custom.direct` 仍可逃生；绝不生成 `IP-ASN` 规则；`local_port: 10830` 自动生成 P2 专口 `homeport-10830`（遵循 `portOffset`）锁定 `🏠 静态住宅出口`。 |
| `AC-3.3` | `force_doh: true` 防 DNS 地区错位 | `core/config.mjs` (`generateConfig`) | 即使在 `company_direct` 模式下，`force_doh: true` 仍将已选住宅域名及 `custom_domains` 写入 `dns['nameserver-policy']` 走无污染 DoH，且不破坏办公域名 DNS 隔离。 |
| `AC-3.4` | `simulateTraffic` 住宅与办公隔离推演 | `core/config.mjs` (`simulateTraffic`) | `claude.ai` → `🏠 静态住宅出口`、`feishu.cn`/`hisense.com` → `🏢 办公内网`、`:10830` → `P2` + `🏠 静态住宅出口`、`custom.direct` 覆盖 `claude.ai` → `P4` + `🌐 互联网直连`。 |
| `AC-3.5` | 住宅密码脱敏与留空不覆盖 | `hub-server.mjs` (`GET /api/config`, `mergeEditableRules`) | `GET /api/config` 不含明文 `homeport.password`，返回 `hasPassword: true` 与 `passwordMasked`；`mergeEditableRules` 留空密码不覆盖旧密码，传入新密码时正确更新。 |
| `AC-3.6` | `POST /api/homeport/verify` 契约 | `hub-server.mjs` (`POST /api/homeport/verify`) | 未启用与已启用状态下均返回 `{ ok, enabled, durationMs, checks }`，`durationMs` 为非负整数，`checks` 为结构化数组。 |

### 模块 4：Concord 新内核适配 & 安全护栏（AC-4）
| 用例编号 | 验收项 | 覆盖模块 | 核心断言与通过标准 |
|---|---|---|---|
| `AC-4.1` | `engine: 'concord'` 路径收敛在 `data/` 内 | `core/config.mjs` (`generateConfig`) | `engine: 'concord'` 下生成的 `rule-providers.*.path`、`proxy-providers.*.path`、`external-ui` 严格收敛于工作目录内，无 `..` 越界穿越，不依赖已废弃的 `SAFE_PATHS`。 |
| `AC-4.2` | `geoip.metadb` 资产更新与巡检 | `core/lifecycle.mjs` (`cmdUpdateRules`, `cmdDoctor`) | `cmdUpdateRules` 纳管 `geoip.metadb`；`engine: 'concord'` 下缺失 `geoip.metadb` 时 `cmdDoctor` 在 `issues` 中明确告警，补齐后该告警消除。 |
| `AC-4.3` | Concord CLI 适配与 `warnings` 隔离透传 | `core/lifecycle.mjs` (`runDryRun`) | 通过临时 mock `concord` 可执行脚本（严格对齐实测 `concord v0.1.1+3`）验证：① `concord -t -c <cfg>`（绝不传 `-d`/`-f`，传则退出 1）输出 `{"warnings":[...]}` 退出码 0 时透传 `warnings` 且判定通过；② `-t -c <cfg>` 输出 `{"error":"..."}` 退出码 1 时准确拦截；③ Stage 2 以 `concord run -d <dir> -c/-f <cfg>` 启动并完成 4 端点探活。 |
| `AC-4.4` | 代理/策略组与物理网卡防重名护栏 | `core/config.mjs` / `hub-server.mjs` | 代理/策略组（如 `homeport.dialer_proxy`）与物理网卡名（`NET`/`办公`）重名时拒绝生成或保存，防止 Concord `dialer.knows()` 劫持网卡 DNS 片段。 |
| `AC-4.5` | 订阅正则 Rust 兼容性校验 | `core/config.mjs` / `hub-server.mjs` | `subscriptions[].filter` / `exclude_filter` 包含 Rust `regex` 不支持语法（如 `(?n)`、环视 `(?<=...)`/`(?!...)`）时报错拦截；标准合法正则（如 `香港|日本`、`(?i)hk|jp`）正常放行。 |

### 模块 5：新 Hub API、现代 UI 托管与存量回归（AC-5）
| 用例编号 | 验收项 | 覆盖模块 | 核心断言与通过标准 |
|---|---|---|---|
| `AC-5.1` | 只读元数据接口零明文泄露 | `hub-server.mjs` (`GET /api/network/adapters`, `GET /api/credentials/list`) | 两接口均返回 HTTP 200 与结构化数组；`credentials` 列表仅暴露非敏感元数据，绝不返回明文 `secret`/`password`/`token`/`url`。 |
| `AC-5.2` | 双引擎切换干跑校验接口 | `hub-server.mjs` (`POST /api/engine`) | 非法 `engine` 返回 HTTP 400；`dryRunOnly: true` 校验引擎配置与可用性且绝不篡改磁盘 `hinet-rules.yaml`。 |
| `AC-5.3` | 现代 Web UI 优先托管与 `?ui=legacy` 回退 | `hub-server.mjs` (`GET /`, `GET /?ui=legacy`) | `GET /` 优先返回 `hinet/hub-ui-next/dist/index.html`；`GET /?ui=legacy` 稳定回退旧版 `hinet/hub-ui/index.html`。 |
| `AC-5.4` | 存量测试零回退门禁（手工/流水线联合执行） | `hinet-v2.test.mjs`, `resilience.test.mjs` | 存量 44 条用例（32 + 12）全部通过，零回归。 |

---

## 三、人工 / 端到端补充验收项（WSL2 全链路切换前核查）
1. **现代前端 UI 交互核查**：切换模式/场景卡片不清空未保存表单草稿；`engine === 'concord'` 时 TUN 协议栈改只读徽章；Dry-Run 抽屉区分展示 `warnings` 隔离态；WebSocket 断线指数退避重连且切页清零错误角标。
2. **WSL2 沙箱真实内核联调**：使用最新 Linux `bin/HiNetManager`（及可用 Linux `concord` 二进制）在隔离端口（`+10000`）验证配置生成、热重载、88 条离线路由用例与双 UI 双端访问。
3. **Windows 真机上线前门禁**（不在本次 WSL2 阶段改动生产）：确认 `geoip.metadb` 已随包预置，确认强杀恢复与 `rescue.cmd` 可用，再灰度切换默认引擎。
