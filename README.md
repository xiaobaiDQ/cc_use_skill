# VPS & Static-IP Clash Landing (`vps-clash-landing`)

一套可直接交给 **任意 AI Agent**（Antigravity、Codex、Claude Code、Cursor、Windsurf 等）或 **纯手动命令行** 执行的自动化工具包：支持 **轻量 Linux VPS 一键部署原生 `sing-box`** 与 **现成美国/海外静态住宅 SOCKS5/HTTP 代理一键接入** 两种模式，自动配置本地 **Clash Verge Rev（Mihomo）** 实现「机场中转 ➔ 独享静态 IP 落地」、防浏览器 DoH/QUIC 泄漏、覆盖网页版与 **Claude Code CLI**，并提供可选的 Windows 物理网卡断网锁死（Kill Switch）。

---

## 一、核心特性

- **双模式自动识别（VPS + 静态住宅代理全支持）**：
  - **模式 A（Linux VPS）**：自动部署原生最新稳定版 `sing-box`（VLESS+Vision+REALITY / Hysteria2 / SS2022 中转落地口），开启内核 **TCP BBR + `fq`**，极简轻量（适配 512 MB 内存 / 5 GB 小盘）。
  - **模式 B（现成静态住宅 SOCKS5 / HTTP 代理）**：直接识别 `IP:PORT:USER:PASS` 或 `socks5://` / `http://` 格式，自动探测认证与 UDP ASSOCIATE 支持，跳过 VPS 部署，直接复用整套防泄漏架构。
- **Clash Verge Rev 2.x 自动化集成**：
  - 自动探测 Clash Verge Rev 2.x 动态哈希命名管道（`\\.\pipe\verge-mihomo-production-*`）与旧版默认管道。
  - 不关闭 TUN 模式，一键将落地 IP 加入 `tun.route-exclude-address` 并热更新。
  - 自动生成全局扩展脚本 `Script.js`（自动备份旧版）：
    - `✈️ 前置中转` 自动优先排列香港 / 日本 / 其他 IEPL 专线节点；
    - `🤖 Claude`（或自定义锁定组）采用 **Fail-Closed** 策略，仅包含你的独享落地节点，绝不混入机场节点或 `DIRECT`；
    - 静态代理模式下默认仅注入 `(中转落地)` 节点，避免内地直连 SOCKS5 显示误导性的红色 `Error`；
    - 自动开启 Mihomo **`sniffer`**（TLS / QUIC 443 + `parse-pure-ip`）并置顶目标域名 + IPv4/IPv6 CIDR 规则，堵死 Chrome/Edge 内置 DoH 与 QUIC 裸 IP 泄漏。
- **网页版 + Claude Code 全覆盖验收**：
  - 自动同时校验 `https://claude.ai/cdn-cgi/trace` 与 `https://api.anthropic.com/cdn-cgi/trace` 真实出口 IP、Mihomo 置顶规则、嗅探状态、重启持久化状态及第三方 VPN 冲突网卡。
- **Windows 物理网卡防泄漏 Kill Switch**：
  - 仅针对活动物理网卡（如 `WLAN` / `Ethernet`）拦截目标 IP 段出站，自动排除 `Mihomo / Meta Tunnel` 以及 `Hyper-V / vEthernet (WSL)` / `VMware` / `VirtualBox` 虚拟网卡，并将防火墙默认入/出站策略显式设为 `Allow`，不影响国内上网、局域网与虚拟机。
  - 在非交互 Agent 终端无法弹出 UAC 时，自动生成可双击的 `Enable-KillSwitch.bat` / `Disable-KillSwitch.bat`。
- **完整交付说明规范**：Agent 完成后会主动向用户展示拦截 IP 段明细、重启/断网行为表、换订阅/切分组影响以及自助验证方法。

---

## 二、目录结构

```text
vps-clash-landing/
├── README.md                              # 说明文档与命令行快速上手
├── SKILL.md                               # Agent 技能入口指令、双模式流程与交付说明规范
├── agents/
│   └── openai.yaml                        # Codex 等客户端 UI 元数据配置
├── references/
│   └── pitfalls-and-verification.md       # 常见踩坑与排错手册（管道/TUN/SNI/DoH/VPN冲突/UAC/WSL）
└── scripts/
    ├── deploy_singbox_vps.py              # 模式 A：VPS 一键部署与健康验收脚本
    ├── clash_verge_setup.py               # 端点探测 / TUN 排除 / 双模式配置生成 / 出口 IP 全量验收脚本
    └── manage_windows_killswitch.ps1      # Windows 物理网卡防泄漏开关（Enable/Disable/Status + 一键 bat）
```

---

## 三、在任意 AI Agent 中使用

直接把 `vps-clash-landing` 文件夹（或压缩包）交给你的 Agent，说出需求即可：
- **有 Linux VPS**：
  > 「按 `vps-clash-landing/SKILL.md` 帮我把 VPS `<IP>` 部署好并接入 Clash Verge Rev，同时开启防泄漏。」
- **有静态住宅 SOCKS5 / HTTP 代理**：
  > 「按 `vps-clash-landing/SKILL.md` 帮我把这个美国静态 IP `<IP:PORT:USER:PASS>` 接入 Clash Verge Rev 隔离 Claude 和 Claude Code。」

---

## 四、纯命令行快速上手

### 前置依赖
- **Python 3.10+**，安装依赖：
  - 仅用静态代理模式：`pip install pyyaml`
  - 使用 Linux VPS 部署模式：`pip install paramiko pyyaml`
- 本地已安装并运行 **Clash Verge Rev（Mihomo 内核）**。

### 第 0 步：自动探测端点类型（VPS 还是静态代理）

```powershell
python scripts/clash_verge_setup.py probe --endpoint "<IP_OR_IP:PORT:USER:PASS>"
```

### 模式 A：Linux VPS 完整流程

```powershell
# 1. 放行本机到 VPS 的 SSH 22 端口（自动探测 Mihomo 命名管道）
python scripts/clash_verge_setup.py tun-exclude --ip <VPS_IP>

# 2. 在 VPS 上部署 sing-box
$env:VPS_SSH_PASS = "<SSH_PASSWORD>"
python scripts/deploy_singbox_vps.py --host <VPS_IP> --password-env VPS_SSH_PASS --output-json ".\deploy_result.json"
Remove-Item Env:\VPS_SSH_PASS

# 3. 生成配置并写入 Clash Verge Rev 全局扩展脚本（自动备份旧 Script.js）
python scripts/clash_verge_setup.py generate `
  --deploy-json ".\deploy_result.json" `
  --out-dir ".\clash-out" `
  --node-prefix "🇺🇸 US-VPS" `
  --preset claude `
  --apply-verge-script
```

### 模式 B：现成静态住宅 SOCKS5 / HTTP 代理流程

```powershell
# 1. 将静态代理 IP 加入 TUN 排除列表（跳过 SSH 22 测试）
python scripts/clash_verge_setup.py tun-exclude --ip <STATIC_IP> --test-port 0

# 2. 直接生成配置并写入 Clash Verge Rev 全局扩展脚本（默认仅注中转落地，避免直连 Error）
python scripts/clash_verge_setup.py generate `
  --static-proxy "<IP:PORT:USER:PASS>" `
  --static-proxy-type socks5 `
  --static-udp true `
  --out-dir ".\clash-out" `
  --node-prefix "🇺🇸 US-Static" `
  --preset claude `
  --apply-verge-script
```

> 此时打开 **Clash Verge Rev → 订阅 → 全局扩展脚本 → 点击「保存」重载**，切换到 **规则（Rule）模式** 并开启 **TUN 模式**。

### 第 4 步：在线全量验收（网页版 + Claude Code）

```powershell
python scripts/clash_verge_setup.py verify `
  --expected-ip <LANDING_IP> `
  --node-prefix "🇺🇸 US-Static" `
  --check-claude-api
```

### 第 5 步（可选）：开启 Windows 物理网卡防泄漏 Kill Switch

```powershell
# 开启规则（若非交互终端无法弹出 UAC，会自动在 clash-out 生成可双击的 Enable/Disable-KillSwitch.bat）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/manage_windows_killswitch.ps1 -Action Enable -GenerateBatchDir ".\clash-out"

# 查看防火墙规则与第三方 VPN 冲突检查（无需管理员权限）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/manage_windows_killswitch.ps1 -Action Status

# 一键撤销规则
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/manage_windows_killswitch.ps1 -Action Disable
```

---

## 五、用户常见问题速查（FAQ）

1. **没开 Clash / 重启电脑后会漏 IP 吗？影响平时上网吗？**
   - Windows 防火墙规则与 Clash TUN 开关重启后均持久化保留。没开 Clash 时，国内上网与局域网完全正常，但发往 Claude 官方 IP 段（`160.79.104.0/21`、`2607:6bc0::/32`）的流量会被物理网卡防火墙直接阻断，不会暴露本机 IP。
   - 注意：不要在关闭 Clash 时开启其他 VPN 客户端（如 `iKuuuVPN` 等）访问 Claude；改插网线等新物理网卡后请重新执行一次 Kill Switch。
2. **订阅到期换新机场，或在主分组切换其他地区节点会影响 Claude 吗？**
   - 不会。规则写在全局扩展脚本 `Script.js` 中，换新订阅会自动继承；只要保持 **规则（Rule）模式**（不要切到 `Global`），主分组切任何国家节点都不会影响 `🤖 Claude`。
3. **怎么验证网页版与 Claude Code 的真实出口 IP？**
   - 访问 `https://claude.ai/cdn-cgi/trace` 与 `https://api.anthropic.com/cdn-cgi/trace`，核对 `ip=<你的静态 IP>`；不要用普通查 IP 网站首页在规则模式下误判。
4. **安全说明**：本仓库不包含任何个人真实 IP、密码、UUID、私钥或私人机场订阅，可安全分享或纳入版本管理。
