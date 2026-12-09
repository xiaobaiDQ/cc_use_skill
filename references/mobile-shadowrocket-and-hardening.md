# 深度防泄漏加固与移动端（Shadowrocket）同步指南

本文档沉淀了从生产实战中总结的全部网络与 IP 防泄漏细节，适用于 **Windows + Clash Verge Rev（Mihomo）+ Claude Code CLI** 以及 **iOS 小火箭（Shadowrocket）同 IP 同步**。

---

## 一、全量 31 条置顶规则明细（与主流 Claude 规则库 100% 对齐）

由 `clash_verge_setup.py generate --preset claude` 自动置顶注入 `config.rules`（排在任何订阅规则之前，共有 **31 条隔离规则 + 1 条落地 IP `DIRECT` 防回环**）：

1. **核心与 MCP 域名（`DOMAIN-SUFFIX`，7 条）**：
   - `claude.ai`、`claude.com`、`anthropic.com`（含 `api.anthropic.com`、`console.anthropic.com`、`workbench.anthropic.com`、`mcp.anthropic.com`、`cdn.anthropic.com` 等所有子域）
   - `claudeusercontent.com`、`clau.de`
   - `claudemcpclient.com`、`claudemcpcontent.com`
2. **CDN、Auth0 认证与博客（`DOMAIN-SUFFIX`，4 条）**：
   - `anthropic.com.cdn.cloudflare.net`、`servd-anthropic-website.b-cdn.net`
   - `anthropic.auth0.com`、`anthropic-com.ghost.io`
3. **KYC 身份核验域名（`DOMAIN-SUFFIX`，3 条）**：
   - `withpersona.com`、`frompersona.com`、`maps.googleapis.com`
4. **验证、监控、反欺诈与支付（`DOMAIN-SUFFIX`，7 条 + `DOMAIN-KEYWORD`，3 条）**：
   - `challenges.cloudflare.com`、`statsigapi.net`、`statsig.com`、`sentry.io`、`stripe.com`、`stripe.network`
   - `browser-intake-us5-datadoghq.com`（精确根域名，因中间为连字符 `-`，`datadoghq.com` 后缀抓不到）
   - `DOMAIN-KEYWORD,datadog`、`DOMAIN-KEYWORD,sentry`、`DOMAIN-KEYWORD,sift`（反欺诈通配兜底）
5. **客服与隐私统计 Widget（`DOMAIN-SUFFIX`，3 条）**：
   - `intercom.io`、`intercomcdn.com`、`cdn.usefathom.com`
6. **NTP 时间同步（`GEOSITE`，1 条）**：
   - `GEOSITE,category-ntp`（需客户端存在 `geosite.dat`，Clash Verge Rev 默认自带）
7. **官方 IP 段与 ASN 底层兜底（3 条，`no-resolve`）**：
   - `IP-CIDR,160.79.104.0/21,<LOCK_GROUP>,no-resolve`（覆盖 `160.79.104.0` ～ `160.79.111.255`，共 2048 个 IP）
   - `IP-CIDR6,2607:6bc0::/32,<LOCK_GROUP>,no-resolve`
   - `IP-ASN,399358,<LOCK_GROUP>,no-resolve`（Anthropic 自治系统号，需 `ASN.mmdb`，Clash Verge Rev 默认自带）

> **关于其他境外网站**：在 **规则（Rule）模式**下，上述规则之外的 Google、YouTube、GitHub、下载等所有境外流量依然走订阅默认策略组（如 `Default Proxy`），**不会消耗或暴露你的静态落地 IP**；国内流量依然走 `DIRECT`。

---

## 二、纵深防御原理与重启持久化

### 1. Windows 物理网卡 Kill Switch 是如何“知道”你开没开 Clash 的？
防火墙**不需要主动检测 Clash 进程**，它只在物理网卡（如 `WLAN` / `Ethernet`）出口执行一条硬规则：拦截目标 IP 为 `160.79.104.0/21` 和 `2607:6bc0::/32` 的出站数据包。
- **未开 Clash / 未开 TUN**：浏览器或终端直接把明文目标为 `160.79.104.x` 的数据包发往 `WLAN` ➔ **在网卡门口被当场截断**，绝不漏出本机 IP；国内网站、局域网、WSL/虚拟机均因为规则默认 `Allow` 而完全不受影响。
- **开启 Clash（TUN 模式）**：流量先进入 `Meta` 虚拟网卡，由 Mihomo 加密封装进中转隧道，外层目标 IP 变成**机场中转服务器 IP**后再经 `WLAN` 发出 ➔ `WLAN` 防火墙放行加密隧道包，最终由静态落地 IP 解密送达 Claude。

### 2. 为什么还要执行 `lock-global`（把 `GLOBAL` 分组也指向落地节点）？
- **防“手滑切到全局模式”漏洞**：在 Clash 顶部的 **全局（Global）模式**下，内核会跳过全部 31 条置顶规则，直接把所有流量交给 `GLOBAL` 分组；如果 `GLOBAL` 默认停在机场 `Auto` 测速组，数据包会加密打包发往机场服务器，物理网卡防火墙看不穿加密隧道内层目标而放行，导致 Claude 流量意外从机场出口泄漏。
- 运行 `python scripts/clash_verge_setup.py lock-global --node-prefix "<NODE_PREFIX>"` 后：
  - 平时在 **规则（Rule）模式**下 `GLOBAL` 不起作用，其他境外网站依然走机场；
  - 万一误点到 **全局（Global）模式**，也只会走你的独享落地 IP，彻底消除最后的误操作缝隙。

### 3. 重启电脑后的持久化表现
- **Windows 防火墙规则**：OS 级永久生效，开机即拦截物理网卡直连 Claude，**无需任何后台脚本常驻**。
- **Clash 全局扩展脚本与 TUN 开关**：保存在 `Script.js` 与 `verge.yaml`（`enable_tun_mode: true`），每次打开 Clash 自动加载；若希望开机自动启动，可在 Clash Verge Rev「设置 → 系统设置」中打开「开机自启」。
- **两个唯一前提**：① 不要在关掉 Clash 时开启其他 VPN 客户端（如第三方单协议 VPN）访问 Claude；② 若改用网线 `Ethernet` 或手机 USB 共享等新物理网卡，插上后再执行一次 `Enable-KillSwitch.bat`。

---

## 三、客户端侧（Claude Code CLI / WSL / 浏览器）加固

1. **Windows 原生终端 Claude Code CLI**：
   - 在 Clash TUN 模式下**不需要**配置 `HTTP_PROXY` / `HTTPS_PROXY`，也不得残留第三方反代 `ANTHROPIC_BASE_URL`。
   - 使用 `python scripts/clash_verge_setup.py claude-hygiene --apply-privacy` 可一键审计 `~/.claude` 与 `~/.claude.json` 是否有残留中转/旧凭证，并备份后写入：
     ```json
     "DISABLE_TELEMETRY": "1",
     "DISABLE_ERROR_REPORTING": "1"
     ```
2. **WSL 2 终端自检**：若同时在 WSL 2 中使用 Claude Code，首次使用前执行 `curl -s https://api.anthropic.com/cdn-cgi/trace | grep ip=`，确认与 Windows 主机一样输出 `<LANDING_IP>`。
3. **浏览器与桌面客户端选择**：
   - **不建议安装重型 Electron 桌面端**（少一个常驻后台进程），用 **固定主力浏览器网页版 + Claude Code CLI** 最可控。
   - **多浏览器通用性**：系统级 TUN 下所有浏览器共用同一套隔离规则，偶尔换另一个无代理扩展、无旧封号 Cookie 残留的干净浏览器登录并不高危；平时固定使用一个浏览器体验最稳。
   - **指纹浏览器**：单号个人自用通常无需购买指纹浏览器（在 Chrome/Edge 新建一个干净专用 Profile 即可）；仅多号防关联或旧设备曾被封号重新起步时才需考虑。

---

## 四、iPhone 小火箭（Shadowrocket）同 IP 同步指南

让手机与电脑共用同一个静态落地 IP，避免跨 IP 异地风控：

1. **生成扫码二维码**：
   ```powershell
   python scripts/clash_verge_setup.py shadowrocket-qr --static-proxy "<IP:PORT:USER:PASS>" --remark "US-Static-Claude" --out-png ".\shadowrocket-qr.png"
   ```
   用小火箭首页左上角「扫一扫」导入节点。
2. **扫码后必改两项（节点 `i` 编辑页）**：
   - **代理通过（Proxy By）**：选中一条当前能正常打开 Google 的机场节点作为第一跳中转（二维码无法自动绑定你本地订阅里的节点）。
   - **UDP 转发**：**关闭**。在链式代理 + SOCKS5 下开启 UDP 转发极易导致 Google / Cloudflare QUIC 卡死报错「无网络连接」。
3. **小火箭路由踩坑与最稳用法**：
   - 小火箭本地 `[Rule]` 纯文本默认只支持 `PROXY / DIRECT / REJECT` 策略名，直接把规则目标写成节点备注名（如 `US-Static-Claude`）会导致解析失败并提示「无网络连接」。
   - 机场自带的远程策略组规则也可能抢走 `claude.ai` 到香港/日本/台湾节点，即使首页选了静态节点也会被覆盖。
   - **最稳做法**：在首页选中 `US-Static-Claude` 后，将 **全局路由** 设为 **代理（Proxy）**（或仅在确认规则完全走对时用 **配置**），重开 VPN 开关后用 Safari 打开 `https://claude.ai/cdn-cgi/trace`，亲眼确认 `ip=<LANDING_IP>` 再打开 Claude App。
4. **iOS 隐私与退场习惯**：
   - 国区 Apple ID（云上贵州）无 iCloud 专用代理；非国区账号请关闭 **iCloud 专用代理** 及 **Safari → 隐藏 IP 地址**。
   - **彻底关闭 Claude App**：切回普通机场节点或关闭小火箭前，务必上划杀掉 Claude App 后台卡片、关闭 Safari 的 `claude.ai` 标签页，并在「设置 → 通用 → 后台 App 刷新」中关闭 Claude。
   - **内购充值风险提示**：优先使用与落地 IP 同地区（如美区）Apple ID + 正规渠道礼品卡内购；若使用低价区礼品卡内购，兑换与订阅全程**继续保持静态美国 IP**，切勿为了充值把 Claude 切去其他国家 IP，且避开来路不明的黑卡。
