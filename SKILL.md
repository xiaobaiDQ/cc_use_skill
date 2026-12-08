---
name: vps-clash-landing
description: Configure Clash Verge Rev (Mihomo) for clean fixed-IP landing with DoH/QUIC leak protection and optional Windows physical-adapter Kill Switch — supporting BOTH Linux VPS deployment (lightweight sing-box: VLESS+Vision+REALITY, Hysteria2, SS2022 relay) AND ready-to-use static residential SOCKS5/HTTP proxies (IP:PORT:USER:PASS). Use when setting up a clean fixed exit IP in Clash, isolating AI/target domains (such as Claude and Claude Code), or blocking direct leaks when Clash is off. Do not use for unrelated local networking or non-Clash/Mihomo proxy clients.
---

# VPS & Static-IP Clash Landing

Automates end-to-end fixed-IP landing integration in **Clash Verge Rev (Mihomo)** with strict Fail-Closed domain/CIDR locking, DoH/QUIC leak protection, and an optional Windows physical-adapter Kill Switch. Supports two landing backends:
- **Mode A — Linux VPS (Ubuntu/Debian)**: Deploys lightweight native `sing-box` (VLESS+Vision+REALITY, Hysteria2, SS2022 relay) via SSH.
- **Mode B — Static Residential Proxy (`IP:PORT:USER:PASS` or `socks5://` / `http://`)**: Skips VPS deployment and wires the SOCKS5/HTTP proxy directly into Clash Verge Rev's relayed landing + anti-leak architecture.

## Prerequisites & Safety Boundaries

- **Authorization**: Confirm landing mode (VPS vs Static Proxy), target lock scope (e.g. Claude preset vs custom domains/CIDRs), and whether to enable Windows Firewall Kill Switch before mutating live systems.
- **Credential hygiene**: Pass VPS SSH passwords via `--password-env` or `--key-file` whenever possible; remove temporary env vars immediately; never persist SSH passwords or REALITY private keys in generated client artifacts.
- **No `hosts` mutation**: Never block target domains via `C:\Windows\System32\drivers\etc\hosts` (that breaks resolution even when Clash is active). Use physical-adapter Windows Firewall rules instead.
- **No UAC bypass**: If running inside a non-interactive terminal where `Start-Process -Verb RunAs` fails (`The request is not supported`), generate clickable `Enable-KillSwitch.bat` / `Disable-KillSwitch.bat` launchers and let the user confirm the standard Windows UAC dialog.

## Standard Workflow

### 0. Probe Endpoint & Inspect Local Environment (Read-Only)

Before attempting SSH or mutating Clash configs, probe the user-supplied endpoint to determine whether it is a Linux VPS (SSH) or a ready-to-use static SOCKS5/HTTP proxy (and whether SOCKS5 UDP ASSOCIATE works):

```powershell
python scripts/clash_verge_setup.py probe --endpoint "<IP_OR_IP:PORT:USER:PASS>"
```

- If `detected_kind == "vps-ssh"`: follow **Step 1 -> Step 2 (Mode A) -> Step 3A -> Step 4 -> Step 5 -> Step 6**.
- If `detected_kind` is `"static-socks5"` or `"static-http"`: skip Step 2 (`deploy_singbox_vps.py`), and follow **Step 1 (with `--test-port 0`) -> Step 3B -> Step 4 -> Step 5 -> Step 6**.
- Also inspect active Windows network adapters (`Get-NetAdapter | Where-Object Status -eq Up`) and warn the user if a **third-party VPN adapter** (such as `iKuuuVPN`, WireGuard, OpenVPN) is running, as it conflicts with Clash TUN and bypasses physical-NIC Kill Switch rules.

### 1. Exclude Landing IP from Local Clash TUN

Adds `<LANDING_IP>/32` to `tun.route-exclude-address` in `config.yaml` (with backup) and live-patches the auto-discovered Mihomo named pipe (supports Clash Verge Rev 2.x hashed pipe names like `\\.\pipe\verge-mihomo-production-*`):

```powershell
# For Linux VPS (also tests SSH port 22 reachability):
python scripts/clash_verge_setup.py tun-exclude --ip <LANDING_IP>

# For Static SOCKS5/HTTP proxy (skip SSH port 22 test):
python scripts/clash_verge_setup.py tun-exclude --ip <LANDING_IP> --test-port 0
```

### 2. (Mode A Only) Deploy Lightweight `sing-box` on Linux VPS

Installs official `sing-box` `.deb`, enables kernel TCP `BBR + fq`, configures UFW only if already active, and starts 3 inbounds:
- **VLESS + Vision + REALITY** (TCP `443`, auto-verified TLSv1.3 + `h2` SNI) for direct fallback
- **Hysteria2** (UDP `20883`) for high-loss direct fallback
- **Shadowsocks-2022 (`2022-blake3-aes-128-gcm`)** (TCP/UDP `20884`) for **airport `dialer-proxy` relay** (avoids upstream airport SNI sniffing/hijacking)

```powershell
$env:VPS_SSH_PASS = "<PASSWORD>"
python scripts/deploy_singbox_vps.py --host <VPS_IP> --password-env VPS_SSH_PASS --install-pubkey <PUBKEY_PATH> --output-json <RESULT_JSON>
Remove-Item Env:\VPS_SSH_PASS
```

### 3. Generate & Apply Clash Verge Rev Configurations

Generates `standalone-clash.yaml`, `proxies-snippet.yaml`, and `verge-override-script.js`, and writes `Script.js` with automatic timestamped backup (`Script.js.bak.<ts>`):

- **Mode A (Linux VPS)**:
  ```powershell
  python scripts/clash_verge_setup.py generate --deploy-json <RESULT_JSON> --out-dir <OUT_DIR> --node-prefix "🇺🇸 US-VPS" --preset claude --apply-verge-script
  ```
- **Mode B (Static Residential SOCKS5 / HTTP Proxy)**:
  ```powershell
  python scripts/clash_verge_setup.py generate --static-proxy "<IP:PORT:USER:PASS>" --static-proxy-type socks5 --static-udp true --out-dir <OUT_DIR> --node-prefix "🇺🇸 US-Static" --preset claude --apply-verge-script
  ```
  - By default in static-proxy mode, when airport subscription nodes exist, only the relayed node `(中转落地)` is placed in `🤖 Claude` to avoid displaying a confusing red `Error` direct node on mainland networks (pass `--include-direct-fallback` only if the user explicitly wants a direct backup node).
  - Use `--preset none --extra-domain example.com --extra-cidr 203.0.113.0/24` to lock custom targets instead of Claude.

After `--apply-verge-script`, remind the user to:
1. Disconnect any third-party VPN client (e.g. `iKuuuVPN`).
2. Open **Clash Verge Rev -> Profiles (订阅) -> Global Extension Script (全局扩展脚本)** and click **Save (保存)** to recompile.
3. Confirm **Rule (规则)** mode + **TUN** enabled, `🤖 Claude` on the relayed landing node, and `✈️ 前置中转` on a fast node (IEPL preferred).

### 4. Optional: Windows Physical-Adapter Kill Switch

Blocks target CIDRs (`160.79.104.0/21`, `2607:6bc0::/32` by default) on active physical adapters (`WLAN`, `Ethernet`, etc.) while excluding `Mihomo` / `Meta Tunnel` and virtual adapters (`Hyper-V` / `vEthernet (WSL)`, `VMware`, `VirtualBox`) and keeping firewall defaults set to `Allow`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/manage_windows_killswitch.ps1 -Action Enable -GenerateBatchDir <OUT_DIR>
```

- If UAC elevation fails in a non-interactive terminal (exit code `2`), instruct the user to double-click `<OUT_DIR>\Enable-KillSwitch.bat` (which invokes standard Windows UAC) and then verify with `-Action Status`.
- Use `-Action Status` to inspect active rules/profiles without elevation, or `-Action Disable` (`Disable-KillSwitch.bat`) to remove them.

### 5. Verify Live State, Rules, Latency & Real Exit IPs (Web + Claude Code)

Auto-discovers the active Mihomo pipe, verifies top-priority rules, `sniffing: true`, relay selection, node latency, persistence (`verge.yaml`), active adapters, and real exit IP across BOTH `claude.ai` and `api.anthropic.com` (Claude Code):

```powershell
python scripts/clash_verge_setup.py verify --expected-ip <LANDING_IP> --node-prefix "🇺🇸 US-Static" --check-claude-api
```

### 6. Mandatory Post-Completion User Briefing (交付后必答说明)

After Step 5 passes (and Kill Switch `-Action Status` is verified if enabled), ALWAYS deliver a concise, plain-language summary covering the 6 questions users care most about:

1. **隔离与拦截明细**：明确展示 Windows 防火墙物理网卡拦截的具体专用 IP 段（如 `160.79.104.0/21`、`2607:6bc0::/32` 及绑定网卡名称）和 Clash 置顶锁定的域名/关键词/GEOSITE/IP/ASN 规则清单（含 `IP-ASN,399358`）。
2. **双段链路与节点说明**：讲清「第一跳 `✈️ 前置中转`（机场节点，是否选 IEPL 仅决定速度/稳定性）➔ 第二跳落地节点（你的独享/静态 IP，决定目标服务看到的真实出口身份）」；若存在直连备选节点且测速显示 `Error`，说明原因并明确保持选中 `(中转落地)` 即可。
3. **不开 Clash / 关机重启 / 断网时的行为表**：
   - 明确 Windows 防火墙规则与 Clash TUN 开关均已落盘持久化，重启电脑依然生效。
   - 没开 Clash 或没开 TUN 时：**普通国内上网与局域网完全正常**，但目标服务（Claude / Claude Code）会被防火墙直接拦截、绝不泄漏本机 IP；中转或静态 IP 断线时也会 Fail-Closed 报错断开，不回落脏 IP。
   - 明确提醒 2 个前提：**不要在关 Clash 时用其他 VPN（如 `iKuuuVPN`）访问目标服务**；**更换新物理网卡（如改插网线/手机 USB 共享）时需重新运行一次 Kill Switch**。
4. **换订阅与切换其他分组**：说明全局扩展脚本 `Script.js` 对所有订阅自动生效，订阅到期换新机场或在主分组切其他国家节点都不影响锁定分组；只需保持 **规则（Rule）模式**，不要切到 `Global` 全局模式。
5. **自助验收方法（网页 + Claude Code + WSL）**：
   - 浏览器/终端访问 `https://claude.ai/cdn-cgi/trace` 与 `https://api.anthropic.com/cdn-cgi/trace`，确认 `ip=<LANDING_IP>`（或在 Clash「连接」页搜索目标域名查看链路）。
   - 提醒不要用普通第三方查 IP 网站首页误判（规则模式下它们走默认机场分组）。
   - 若检测到本机有 WSL 虚拟网卡，提醒在 WSL 终端内也执行 `curl -s https://api.anthropic.com/cdn-cgi/trace | grep ip=` 复核。
6. **回滚与维护入口**：标明 `Script.js.bak.*` 备份位置以及 `Enable-KillSwitch.bat` / `Disable-KillSwitch.bat`（或 `-Action Disable`）一键恢复路径。

## Troubleshooting Reference

When diagnosing hashed Clash Verge Rev 2.x named pipes, empty SSH banners, `REALITY authentication failed` over relays, SOCKS5 direct `Error`, browser DoH/QUIC bare-IP leaks, third-party VPN conflicts, non-interactive UAC errors, or Claude Code/WSL checks, read [references/pitfalls-and-verification.md](references/pitfalls-and-verification.md).
