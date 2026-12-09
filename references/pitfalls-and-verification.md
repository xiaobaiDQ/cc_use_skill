# Pitfalls & Verification Reference

## 1. Clash Verge Rev 2.x Dynamic Named Pipes
- **Symptom**: `FileNotFoundError: [Errno 2] No such file or directory: '\\\\.\\pipe\\verge-mihomo'`.
- **Cause**: Newer Clash Verge Rev builds name the Mihomo controller pipe with a build/instance hash (e.g., `\\.\pipe\verge-mihomo-production-<sha256>` or `\\.\pipe\verge-mihomo-sidecar-release-<sha256>`).
- **Fix**: `clash_verge_setup.py` defaults to `--pipe auto`, which scans `\\.\pipe\\` for the active `verge-mihomo*` pipe automatically (falling back to `config.yaml`'s `external-controller-pipe`).

## 2. Static Residential Proxy vs Linux VPS (`IP:PORT:USER:PASS`)
- **Symptom**: Running `deploy_singbox_vps.py` fails with `No banner` / `Error reading SSH protocol banner` even after TUN exclusion.
- **Cause**: The user supplied a ready-to-use static residential SOCKS5/HTTP proxy (`IP:PORT:USER:PASS`), not an Ubuntu/Debian VPS with SSH.
- **Fix**: Always run `scripts/clash_verge_setup.py probe --endpoint "<SPEC>"` first. If it returns `static-socks5` or `static-http`, skip `deploy_singbox_vps.py` and run `clash_verge_setup.py generate --static-proxy "<SPEC>"`.

## 3. Direct Static SOCKS5 Node Showing Red `Error` in Clash Verge UI
- **Symptom**: `(中转落地)` works fast (e.g., ~300 ms), while `(直连)` shows red `Error` in delay tests.
- **Cause**: Plain SOCKS5 has no TLS obfuscation and is commonly dropped or blocked when dialed directly from mainland China ISPs.
- **Fix**: In static-proxy mode, `clash_verge_setup.py generate --static-proxy` omits the direct node whenever airport relay nodes exist (unless `--include-direct-fallback` is explicitly passed). If a direct fallback is kept, remind the user that `Error` on `(直连)` is expected and to keep `(中转落地)` selected.

## 4. Clash TUN Intercepts SSH Port 22 (VPS Mode)
- **Symptom**: `ssh` closes immediately or `paramiko` raises `Error reading SSH protocol banner` (`EOFError`). Socket `getsockname()` shows `198.18.0.1`.
- **Cause**: Clash TUN captures TCP 22 to the VPS IP and routes it through an airport node that blocks port 22.
- **Fix**: Run `scripts/clash_verge_setup.py tun-exclude --ip <VPS_IP>` to add `<VPS_IP>/32` to `tun.route-exclude-address` and hot-patch Mihomo without turning off TUN.

## 5. Airport SNI Sniffing Hijacks Relayed REALITY / Hy2 (VPS Mode)
- **Symptom**: Direct `VLESS-REALITY` / `Hy2` delay tests succeed, but `dialer-proxy` relay tests fail with `REALITY authentication failed` or timeouts in Mihomo logs.
- **Cause**: Upstream airport nodes enable `sniffing` / `destOverride` and redirect traffic carrying `www.microsoft.com` or `bing.com` SNI to Microsoft/Bing instead of the VPS IP.
- **Fix**: Always use **Shadowsocks-2022 (`2022-blake3-aes-128-gcm`)** (no TLS/QUIC SNI header) for the VPS `dialer-proxy` relay node, keeping VLESS-REALITY and Hy2 for direct fallback.

## 6. Browser Built-in DoH & QUIC Bare-IP Leaks
- **Symptom**: Domain rules are configured, yet Mihomo logs show `[UDP] <TARGET_IP>:443 match Match using 🐟 漏网之鱼[airport-node]`.
- **Cause**: Chrome/Edge built-in Secure DNS (`chrome.cloudflare-dns.com`) resolves target IPs directly and opens QUIC (`UDP 443`) to bare IPs without Mihomo seeing the domain.
- **Fix**: Ensure `config.sniffer` (`enable: true`, `parse-pure-ip: true`, `override-destination: true`, `TLS` + `QUIC` ports `443`) AND explicit `IP-CIDR` / `IP-CIDR6` rules for the target service are placed at the top of `config.rules`.

## 7. Third-Party IP Checker Mismatches & Claude Code / WSL Verification
- **Symptom**: An external "IP Risk Checker" website shows the airport IP instead of the landing IP while Clash is in `Rule` mode.
- **Cause**: The checker website tests from its own domain (which hits `🔰 选择节点` / `Default Proxy`), not from the target service domain.
- **Verification**:
  - Web Claude: `https://claude.ai/cdn-cgi/trace`
  - Claude Code CLI / API: `https://api.anthropic.com/cdn-cgi/trace` (verify with `clash_verge_setup.py verify --expected-ip <IP> --check-claude-api`)
  - WSL 2: Run `curl -s https://api.anthropic.com/cdn-cgi/trace | grep ip=` inside WSL to verify WSL traffic also exits via `<IP>`.
  - To inspect IP risk scores without switching to Global mode, query the IP directly by URL (e.g., `https://ping0.cc/ip/<IP>` or `https://scamalytics.com/ip/<IP>`).

## 8. Windows Firewall Kill Switch Gotchas
- **Disabled profiles**: If `Get-NetFirewallProfile` shows `Enabled = False`, firewall rules have no effect. Enabling profiles with `-DefaultInboundAction Allow -DefaultOutboundAction Allow` activates block rules with zero side effects on LAN, WSL, VMware/VirtualBox, or other apps.
- **Virtual & third-party VPN adapters**: Exclude `Hyper-V` / `vEthernet` (WSL), `Mihomo` / `Meta Tunnel`, `VMware`, `VirtualBox`, `Bluetooth`, `TAP`, and warn if a third-party VPN adapter (e.g., `iKuuuVPN`, `WireGuard`, `OpenVPN`) is `Up` — third-party VPN tunnels bypass physical-NIC block rules and must be disconnected when using Clash.
- **Non-interactive UAC error (`The request is not supported`)**: AI agent terminals often cannot launch `Start-Process -Verb RunAs`. Pass `-GenerateBatchDir <OUT_DIR>` to generate clickable `Enable-KillSwitch.bat` and `Disable-KillSwitch.bat` helpers so the user can trigger standard Windows UAC with a double-click, then verify with `-Action Status`.
- **Switching physical NICs**: Rules bind to active physical adapters at enable time (e.g., `WLAN`). If the user later switches to wired `Ethernet` or USB tethering, re-run `Enable-KillSwitch.bat` while that adapter is `Up`.
- **PowerShell 5.1 encoding**: Keep `.ps1` scripts pure ASCII so UTF-8-without-BOM files never break on Chinese/CJK Windows locales.

## 9. Accidental `Global` Mode Leak (`GLOBAL` Pointing to Airport `Auto`)
- **Symptom**: Switching Clash top mode from `Rule` to `Global` causes Claude traffic to leave via the airport `Auto` node, and the physical-NIC firewall does **not** block it.
- **Cause**: In `Global` mode, Mihomo bypasses all top rules and forwards traffic encrypted to the airport server selected in `GLOBAL`; the physical-NIC firewall only inspects the outer tunnel destination IP (the airport server), not the encrypted inner destination.
- **Fix**: Run `python scripts/clash_verge_setup.py lock-global --node-prefix "<NODE_PREFIX>"` (or pass `--lock-global` to `verify`) so `GLOBAL` points to the exact landing node name from `GLOBAL.all` (e.g., `PUT /proxies/GLOBAL` with `{"name": "..."}`, note `GLOBAL.all` contains the landing proxy name, not necessarily the `🤖 Claude` group name).

## 10. Third-Party Checker Async UI Flash & Rule-Mode Mismatch
- **Symptom**: Opening a third-party "Claude AI IP Risk Checker" shows airport IPs on the general/Cloudflare cards, or briefly flashes Chinese placeholder text on refresh before rendering the English static-IP ISP.
- **Cause**: Frontend async rendering updates fastest domestic/CDN probes first before the Claude-specific endpoint resolves; general checker cards hit `Default Proxy` in `Rule` mode rather than `🤖 Claude`.
- **Fix**: Verify directly via `https://claude.ai/cdn-cgi/trace` and `https://api.anthropic.com/cdn-cgi/trace`. If checking the landing IP on a third-party site in `Global` mode, ensure step #9 (`lock-global`) is already applied first, then switch back to `Rule` mode immediately.

## 11. iOS Shadowrocket Chained SOCKS5 Hangs & `[Rule]` Remark Rejection
- **Symptom**: On iPhone Shadowrocket, editing `[Rule]` with a node remark causes `No Internet Connection`, or chaining SOCKS5 via `Proxy By` passes latency tests yet fails to open Google/Claude, or hits Taiwan/Japan nodes in `Config` routing mode.
- **Cause**: Shadowrocket `[Rule]` expects `PROXY`/`DIRECT`/`REJECT` or policy group names rather than raw node remarks; chained SOCKS5 with `UDP Forwarding` ON frequently stalls QUIC (`UDP 443`); remote configs may contain policy groups overriding Home selection.
- **Fix**: Generate QR via `clash_verge_setup.py shadowrocket-qr`, bind a working airport relay in `Proxy By`, turn **UDP Forwarding OFF**, set `Global Routing = Proxy` while using Claude, and verify `https://claude.ai/cdn-cgi/trace` in Safari before opening the Claude App.

## 12. Full Claude / MCP / KYC / Datadog / Sift / NTP / AS399358 Alignment
- **Cause**: Claude Code and web sessions communicate not only with `claude.ai` and `anthropic.com`, but also MCP domains (`claudemcpclient.com`, `claudemcpcontent.com`), Auth0 (`anthropic.auth0.com`), BunnyCDN/Cloudflare CDN, Persona KYC (`withpersona.com`, `frompersona.com`, `maps.googleapis.com`), Datadog exact root (`browser-intake-us5-datadoghq.com`, hyphenated so `datadoghq.com` suffix misses it), fraud/telemetry keywords (`datadog`, `sentry`, `sift`), `GEOSITE,category-ntp`, `160.79.104.0/21`, `2607:6bc0::/32`, and `IP-ASN,399358`.
- **Fix**: `clash_verge_setup.py generate --preset claude` injects all 31 top rules (and `manage_windows_killswitch.ps1` blocks `160.79.104.0/21` + `2607:6bc0::/32` on physical adapters by default).

## 13. Claude Code `~/.claude` Credential & Telemetry Hygiene
- **Symptom**: Uncertainty whether old `ANTHROPIC_BASE_URL` / proxy env vars or telemetry settings remain in `~/.claude/settings.json`.
- **Fix**: Run `python scripts/clash_verge_setup.py claude-hygiene --apply-privacy` to audit `~/.claude` and `~/.claude.json` (checks `ANTHROPIC_BASE_URL`/`HTTP_PROXY` leftovers without altering `oauthAccount`) and optionally add `DISABLE_TELEMETRY=1` and `DISABLE_ERROR_REPORTING=1`.
