"""Configure Clash Verge Rev (Mihomo) for VPS or static SOCKS5/HTTP relay landing, leak protection, and verification."""

import argparse
import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import yaml

CLAUDE_PRESET_DOMAINS = [
    # Core Claude / Anthropic & MCP domains
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "clau.de",
    "claudemcpclient.com",
    "claudemcpcontent.com",
    # CDN, Auth & Blog
    "anthropic.com.cdn.cloudflare.net",
    "servd-anthropic-website.b-cdn.net",
    "anthropic.auth0.com",
    "anthropic-com.ghost.io",
    # KYC verification
    "withpersona.com",
    "frompersona.com",
    "maps.googleapis.com",
    # Challenge, Telemetry, Anti-fraud & Billing
    "challenges.cloudflare.com",
    "statsigapi.net",
    "statsig.com",
    "sentry.io",
    "browser-intake-us5-datadoghq.com",
    "stripe.com",
    "stripe.network",
    # Support / Analytics widgets
    "intercom.io",
    "intercomcdn.com",
    "cdn.usefathom.com",
]

CLAUDE_PRESET_KEYWORDS = [
    "datadog",
    "sentry",
    "sift",
]

CLAUDE_PRESET_GEOSITES = [
    "category-ntp",
]

CLAUDE_PRESET_CIDRS = [
    ("IP-CIDR", "160.79.104.0/21"),
    ("IP-CIDR6", "2607:6bc0::/32"),
]

CLAUDE_PRESET_ASNS = [
    "399358",
]


def default_verge_dir() -> str:
    appdata = os.environ.get("APPDATA", "")
    return os.path.join(appdata, "io.github.clash-verge-rev.clash-verge-rev")


def read_pipe_secret(verge_dir: str) -> str:
    cfg_path = os.path.join(verge_dir, "config.yaml")
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
            if data.get("secret"):
                return str(data["secret"])
    return "set-your-secret"


def resolve_pipe_path(requested_pipe: str | None, verge_dir: str) -> str:
    """Resolve the live Mihomo named pipe (handles Clash Verge Rev 2.x hashed pipe names)."""
    if requested_pipe and requested_pipe.lower() != "auto":
        return requested_pipe

    try:
        pipes = os.listdir(r"\\.\pipe\\")
    except OSError:
        pipes = []

    mihomo_pipes = [p for p in pipes if "verge-mihomo" in p.lower()]
    # Prefer live production/sidecar pipe over legacy default
    for marker in ("verge-mihomo-production", "verge-mihomo-sidecar", "verge-mihomo"):
        for p in mihomo_pipes:
            if p.lower().startswith(marker):
                return rf"\\.\pipe\{p}"

    cfg_path = os.path.join(verge_dir, "config.yaml")
    if os.path.exists(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
            if data.get("external-controller-pipe"):
                return str(data["external-controller-pipe"])

    return r"\\.\pipe\verge-mihomo"


def pipe_request(pipe_path: str, method: str, path: str, secret: str, body_obj: dict | None = None):
    body = json.dumps(body_obj).encode("utf-8") if body_obj is not None else b""
    hdrs = (
        f"{method} {path} HTTP/1.0\r\n"
        f"Host: localhost\r\n"
        f"Authorization: Bearer {secret}\r\n"
    )
    if body_obj is not None:
        hdrs += f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
    payload = hdrs.encode("ascii") + b"\r\n" + body

    with open(pipe_path, "r+b", buffering=0) as f:
        f.write(payload)
        raw = b""
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            raw += chunk
    head, _, resp_body = raw.partition(b"\r\n\r\n")
    status_line = head.decode("utf-8", errors="replace").splitlines()[0] if head else ""
    return status_line, resp_body.decode("utf-8", errors="replace")


def parse_static_proxy_spec(spec: str, proxy_type_hint: str = "auto") -> dict:
    """Parse IP:PORT:USER:PASS or scheme://user:pass@host:port into a dict."""
    raw = spec.strip()
    scheme = None
    host = ""
    port = 0
    username = ""
    password = ""

    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""
        port = int(parsed.port or 0)
        username = urllib.parse.unquote(parsed.username or "")
        password = urllib.parse.unquote(parsed.password or "")
    else:
        parts = raw.split(":")
        if len(parts) == 4:
            host, port_s, username, password = parts
            port = int(port_s)
        elif len(parts) == 2:
            host, port_s = parts
            port = int(port_s)
        else:
            raise ValueError(
                f"Unsupported static proxy format: {spec!r}. Expected IP:PORT:USER:PASS or socks5://user:pass@host:port."
            )

    if not host or port <= 0 or port > 65535:
        raise ValueError(f"Invalid host/port in static proxy spec: {spec!r}")

    ptype = proxy_type_hint.lower()
    if ptype == "auto":
        if scheme in ("socks5", "socks5h"):
            ptype = "socks5"
        elif scheme in ("http", "https"):
            ptype = "http"
        else:
            ptype = "socks5"

    return {
        "type": ptype,
        "tls": scheme == "https",
        "host": host,
        "port": port,
        "username": username,
        "password": password,
    }


def probe_endpoint(host: str, port: int, username: str = "", password: str = "", timeout: float = 6.0) -> dict:
    """Probe whether an endpoint is SSH (VPS), SOCKS5 (with auth & UDP check), or HTTP proxy."""
    info = {
        "host": host,
        "port": port,
        "detected_kind": "unknown",
        "ssh_banner": "",
        "socks5_supported": False,
        "socks5_auth_ok": False,
        "socks5_udp_associate": False,
        "http_proxy_supported": False,
        "trace_ip": "",
        "trace_loc": "",
        "trace_colo": "",
        "error": "",
    }

    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(2.0)
            try:
                banner = s.recv(128)
                if banner:
                    text = banner.decode("utf-8", errors="replace").strip()
                    info["ssh_banner"] = text
                    if text.startswith("SSH-"):
                        info["detected_kind"] = "vps-ssh"
                        return info
            except socket.timeout:
                pass

            # Try SOCKS5 greeting (no-auth=0x00, user/pass=0x02)
            s.settimeout(timeout)
            s.sendall(b"\x05\x02\x00\x02")
            resp = s.recv(2)
            if len(resp) == 2 and resp[0] == 0x05 and resp[1] in (0x00, 0x02):
                info["socks5_supported"] = True
                info["detected_kind"] = "static-socks5"
                auth_ok = resp[1] == 0x00
                if resp[1] == 0x02 and username:
                    ub = username.encode("utf-8")
                    pb = password.encode("utf-8")
                    s.sendall(b"\x01" + bytes([len(ub)]) + ub + bytes([len(pb)]) + pb)
                    aresp = s.recv(2)
                    auth_ok = aresp == b"\x01\x00"
                info["socks5_auth_ok"] = auth_ok
                if auth_ok:
                    try:
                        s.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                        uresp = s.recv(32)
                        if len(uresp) >= 2 and uresp[0] == 0x05 and uresp[1] == 0x00:
                            info["socks5_udp_associate"] = True
                    except OSError:
                        pass
    except Exception as exc:
        info["error"] = str(exc)

    # Verify live exit IP via curl if credentials/proxy detected
    if info["socks5_supported"]:
        auth_prefix = f"{username}:{password}@" if username else ""
        proc = subprocess.run(
            [
                "curl.exe",
                "-s",
                "--max-time",
                "10",
                "--socks5-hostname",
                f"{auth_prefix}{host}:{port}",
                "https://cloudflare.com/cdn-cgi/trace",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        for line in proc.stdout.splitlines():
            if line.startswith("ip="):
                info["trace_ip"] = line.split("=", 1)[1].strip()
            elif line.startswith("loc="):
                info["trace_loc"] = line.split("=", 1)[1].strip()
            elif line.startswith("colo="):
                info["trace_colo"] = line.split("=", 1)[1].strip()
    elif info["detected_kind"] == "unknown":
        auth_prefix = f"{username}:{password}@" if username else ""
        proc = subprocess.run(
            [
                "curl.exe",
                "-s",
                "--max-time",
                "10",
                "-x",
                f"http://{auth_prefix}{host}:{port}",
                "https://cloudflare.com/cdn-cgi/trace",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if "ip=" in proc.stdout:
            info["http_proxy_supported"] = True
            info["detected_kind"] = "static-http"
            for line in proc.stdout.splitlines():
                if line.startswith("ip="):
                    info["trace_ip"] = line.split("=", 1)[1].strip()
                elif line.startswith("loc="):
                    info["trace_loc"] = line.split("=", 1)[1].strip()
                elif line.startswith("colo="):
                    info["trace_colo"] = line.split("=", 1)[1].strip()

    return info


def cmd_probe(args: argparse.Namespace) -> int:
    raw = args.endpoint.strip()
    if ":" not in raw:
        host, port, user, pwd = raw, 22, "", ""
    else:
        parsed = parse_static_proxy_spec(raw, "auto")
        host = parsed["host"]
        port = parsed["port"]
        user = parsed["username"]
        pwd = parsed["password"]

    result = probe_endpoint(host, port, user, pwd, timeout=args.timeout)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def cmd_tun_exclude(args: argparse.Namespace) -> int:
    ip_obj = ipaddress.ip_address(args.ip)
    cidr = f"{ip_obj}/32" if ip_obj.version == 4 else f"{ip_obj}/128"
    verge_dir = args.verge_dir or default_verge_dir()
    cfg_path = os.path.join(verge_dir, "config.yaml")
    secret = args.secret or read_pipe_secret(verge_dir)
    pipe = resolve_pipe_path(args.pipe, verge_dir)

    if os.path.exists(cfg_path):
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = f"{cfg_path}.bak.{ts}"
        shutil.copy2(cfg_path, backup_path)
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = yaml.safe_load(f) or {}
        tun = cfg.setdefault("tun", {})
        excludes = tun.setdefault("route-exclude-address", [])
        if not isinstance(excludes, list):
            excludes = []
        if cidr not in excludes:
            excludes.append(cidr)
        tun["route-exclude-address"] = excludes
        with open(cfg_path, "w", encoding="utf-8") as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)
        print(f"[OK] Updated {cfg_path} (backup: {backup_path})")

    try:
        _, body = pipe_request(pipe, "GET", "/configs", secret)
        live_cfg = json.loads(body)
        tun_live = live_cfg.get("tun", {})
        if args.enable_tun:
            tun_live["enable"] = True
        live_excludes = tun_live.get("route-exclude-address") or []
        if cidr not in live_excludes:
            live_excludes.append(cidr)
        tun_live["route-exclude-address"] = live_excludes
        st, _ = pipe_request(pipe, "PATCH", "/configs", secret, {"tun": tun_live})
        print(f"[OK] Mihomo PATCH /configs ({pipe}) -> {st}")
        time.sleep(1)
    except OSError as exc:
        print(f"[WARN] Could not live-patch Mihomo pipe ({pipe}): {exc}. Disk config.yaml was updated.")

    if args.test_port > 0:
        with socket.create_connection((str(ip_obj), args.test_port), timeout=10) as s:
            local_ip = s.getsockname()[0]
            print(f"[OK] Direct socket test: {local_ip} -> {ip_obj}:{args.test_port}")
            if args.test_port == 22:
                s.settimeout(8)
                banner = s.recv(256)
                print(f"[OK] SSH banner: {banner!r}")
                if not banner:
                    raise RuntimeError("Empty SSH banner; traffic may still be intercepted.")
    return 0


def build_vps_nodes(dep: dict, node_prefix: str, relay_group: str | None) -> tuple[dict | None, list[dict]]:
    host = dep["host"]
    ss2022_node = None
    if relay_group and dep.get("ss2022_port") and dep.get("ss2022_password"):
        ss2022_node = {
            "name": f"{node_prefix}-SS2022 (中转落地)",
            "type": "ss",
            "server": host,
            "port": int(dep["ss2022_port"]),
            "cipher": dep.get("ss2022_method", "2022-blake3-aes-128-gcm"),
            "password": dep["ss2022_password"],
            "udp": True,
            "dialer-proxy": relay_group,
        }

    vless_node = {
        "name": f"{node_prefix}-VLESS (直连)",
        "type": "vless",
        "server": host,
        "port": int(dep.get("vless_port", 443)),
        "uuid": dep["uuid"],
        "network": "tcp",
        "tls": True,
        "udp": True,
        "flow": "xtls-rprx-vision",
        "servername": dep["sni_target"],
        "reality-opts": {
            "public-key": dep["public_key"],
            "short-id": str(dep["short_id"]),
        },
        "client-fingerprint": "chrome",
    }

    hy2_node = {
        "name": f"{node_prefix}-Hy2 (直连)",
        "type": "hysteria2",
        "server": host,
        "port": int(dep.get("hy2_port", 20883)),
        "password": dep["hy2_password"],
        "sni": dep.get("hy2_sni", "bing.com"),
        "skip-cert-verify": True,
        "up": "100 Mbps",
        "down": "500 Mbps",
    }
    return ss2022_node, [vless_node, hy2_node]


def build_static_proxy_nodes(
    spec_obj: dict, node_prefix: str, relay_group: str | None, udp_enabled: bool
) -> tuple[dict | None, list[dict]]:
    ptype = spec_obj["type"]
    label = "SOCKS5" if ptype == "socks5" else "HTTP"

    base = {
        "type": ptype,
        "server": spec_obj["host"],
        "port": int(spec_obj["port"]),
    }
    if spec_obj.get("username"):
        base["username"] = spec_obj["username"]
    if spec_obj.get("password"):
        base["password"] = spec_obj["password"]
    if ptype == "socks5":
        base["udp"] = bool(udp_enabled)
    elif spec_obj.get("tls"):
        base["tls"] = True

    relay_node = None
    if relay_group:
        relay_node = dict(base)
        relay_node["name"] = f"{node_prefix}-{label} (中转落地)"
        relay_node["dialer-proxy"] = relay_group

    direct_node = dict(base)
    direct_node["name"] = f"{node_prefix}-{label} (直连)"
    return relay_node, [direct_node]


def generate_verge_js(
    host: str,
    relay_node: dict | None,
    direct_nodes: list[dict],
    include_direct_when_relayed: bool,
    node_prefix: str,
    relay_group: str,
    lock_group: str,
    preset: str,
    extra_domains: list[str],
    extra_cidrs: list[str],
) -> str:
    top_rules = [f"IP-CIDR,{host}/32,DIRECT,no-resolve"]

    domains = list(CLAUDE_PRESET_DOMAINS if preset == "claude" else [])
    for d in extra_domains:
        if d not in domains:
            domains.append(d)
    for d in domains:
        top_rules.append(f"DOMAIN-SUFFIX,{d},{lock_group}")

    if preset == "claude":
        for kw in CLAUDE_PRESET_KEYWORDS:
            top_rules.append(f"DOMAIN-KEYWORD,{kw},{lock_group}")
        for gs in CLAUDE_PRESET_GEOSITES:
            top_rules.append(f"GEOSITE,{gs},{lock_group}")
        for rtype, cidr in CLAUDE_PRESET_CIDRS:
            top_rules.append(f"{rtype},{cidr},{lock_group},no-resolve")
        for asn in CLAUDE_PRESET_ASNS:
            top_rules.append(f"IP-ASN,{asn},{lock_group},no-resolve")

    for raw_cidr in extra_cidrs:
        net = ipaddress.ip_network(raw_cidr, strict=False)
        rtype = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
        rule = f"{rtype},{net},{lock_group},no-resolve"
        if rule not in top_rules:
            top_rules.append(rule)

    relay_json = json.dumps(relay_node, ensure_ascii=False, indent=4) if relay_node else "null"
    direct_json = json.dumps(direct_nodes, ensure_ascii=False, indent=4)
    inc_direct_js = "true" if include_direct_when_relayed else "false"

    return f"""// Clash Verge Rev Global Extension Script (generated by vps-clash-landing)
function main(config, profileName) {{
  const lockGroupName = {json.dumps(lock_group, ensure_ascii=False)};
  const relayGroupName = {json.dumps(relay_group, ensure_ascii=False)};
  const nodePrefix = {json.dumps(node_prefix, ensure_ascii=False)};
  const landingIpCidr = {json.dumps(f"{host}/32")};
  const includeDirectWhenRelayed = {inc_direct_js};

  if (!Array.isArray(config.proxies)) {{
    config.proxies = [];
  }}

  // 1. Collect original subscription nodes (exclude injected nodes to avoid loops)
  const originalProxies = config.proxies.filter(
    (p) => p && p.name && !p.name.startsWith(nodePrefix)
  );
  const originalNames = originalProxies.map((p) => p.name);
  const hkIepl = originalNames.filter((n) => /香港|\\bHK\\b/i.test(n) && /iepl|iplc/i.test(n));
  const jpIepl = originalNames.filter((n) => /日本|\\bJP\\b/i.test(n) && /iepl|iplc/i.test(n));
  const otherIepl = originalNames.filter(
    (n) => /iepl|iplc/i.test(n) && !/香港|\\bHK\\b|日本|\\bJP\\b/i.test(n)
  );
  const nonIepl = originalNames.filter((n) => !/iepl|iplc/i.test(n));
  const relayProxyNames = [...hkIepl, ...jpIepl, ...otherIepl, ...nonIepl];

  // 2. Build landing nodes (relayed landing first when airport nodes exist; direct nodes optional/fallback)
  const relayNode = {relay_json};
  const directNodes = {direct_json};
  const customProxies = [];
  const hasRelay = relayProxyNames.length > 0 && relayNode;
  if (hasRelay) {{
    customProxies.push(relayNode);
  }}
  if (!hasRelay || includeDirectWhenRelayed) {{
    customProxies.push(...directNodes);
  }}

  config.proxies = [...customProxies, ...originalProxies];

  // 3. Build Fail-Closed lock group and relay group; append landing nodes to end of main select groups
  if (!Array.isArray(config["proxy-groups"])) {{
    config["proxy-groups"] = [];
  }}
  config["proxy-groups"] = config["proxy-groups"].filter(
    (g) => g && g.name !== lockGroupName && g.name !== relayGroupName
  );

  const customNames = customProxies.map((n) => n.name);
  for (const group of config["proxy-groups"]) {{
    if (
      group &&
      group.type === "select" &&
      Array.isArray(group.proxies) &&
      group.proxies.length >= 5 &&
      group.proxies[0] !== "DIRECT" &&
      group.proxies[0] !== "REJECT"
    ) {{
      const cleaned = group.proxies.filter(
        (p) => typeof p === "string" && !p.startsWith(nodePrefix)
      );
      group.proxies = [...cleaned, ...customNames];
    }}
  }}

  const newGroups = [
    {{
      name: lockGroupName,
      type: "select",
      proxies: customNames,
    }},
  ];
  if (relayProxyNames.length > 0) {{
    newGroups.push({{
      name: relayGroupName,
      type: "select",
      proxies: relayProxyNames,
    }});
  }}
  config["proxy-groups"] = [...newGroups, ...config["proxy-groups"]];

  // 4. Prepend top-priority lock rules (override subscription rules)
  if (!Array.isArray(config.rules)) {{
    config.rules = [];
  }}
  const topRules = {json.dumps(top_rules, ensure_ascii=False, indent=4)};
  config.rules = [
    ...topRules,
    ...config.rules.filter((r) => !topRules.includes(r)),
  ];

  // 5. Enable Mihomo sniffer so browser DoH / QUIC bare-IP traffic cannot bypass domain rules
  config.sniffer = {{
    enable: true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": true,
    sniff: {{
      HTTP: {{ ports: [80, "8080-8880"], "override-destination": true }},
      TLS: {{ ports: [443, 8443] }},
      QUIC: {{ ports: [443, 8443] }},
    }},
  }};

  // 6. Exclude landing IP from TUN if profile defines tun
  if (config.tun && typeof config.tun === "object") {{
    if (!Array.isArray(config.tun["route-exclude-address"])) {{
      config.tun["route-exclude-address"] = [];
    }}
    if (!config.tun["route-exclude-address"].includes(landingIpCidr)) {{
      config.tun["route-exclude-address"].push(landingIpCidr);
    }}
  }}

  return config;
}}
"""


def cmd_generate(args: argparse.Namespace) -> int:
    if bool(args.deploy_json) == bool(args.static_proxy):
        raise ValueError("Provide exactly one of --deploy-json (VPS mode) or --static-proxy (static SOCKS5/HTTP mode).")

    if args.deploy_json:
        with open(args.deploy_json, "r", encoding="utf-8") as f:
            dep = json.load(f)
        host = dep["host"]
        relay_node, direct_nodes = build_vps_nodes(dep, args.node_prefix, args.relay_group)
        # VPS VLESS-REALITY / Hy2 work directly, so include direct backups unless --omit-direct is passed
        include_direct = not args.omit_direct
    else:
        spec_obj = parse_static_proxy_spec(args.static_proxy, args.static_proxy_type)
        host = spec_obj["host"]
        udp_enabled = args.static_udp.lower() == "true"
        relay_node, direct_nodes = build_static_proxy_nodes(spec_obj, args.node_prefix, args.relay_group, udp_enabled)
        # Static SOCKS5/HTTP direct usually fails from mainland China; omit direct when relayed unless explicitly requested
        include_direct = bool(args.include_direct_fallback)

    os.makedirs(args.out_dir, exist_ok=True)
    direct_names = [n["name"] for n in direct_nodes]

    proxy_groups = [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": (["⚡ 自动测速"] if len(direct_names) > 1 else []) + direct_names + ["DIRECT"],
        }
    ]
    if len(direct_names) > 1:
        proxy_groups.append(
            {
                "name": "⚡ 自动测速",
                "type": "url-test",
                "url": "https://www.gstatic.com/generate_204",
                "interval": 300,
                "tolerance": 50,
                "proxies": direct_names,
            }
        )

    standalone_obj = {
        "mixed-port": 7897,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["223.5.5.5", "119.29.29.29"],
            "fallback": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
            "fallback-filter": {"geoip": True, "geoip-code": "CN"},
        },
        "proxies": direct_nodes,
        "proxy-groups": proxy_groups,
        "rules": [
            f"IP-CIDR,{host}/32,DIRECT,no-resolve",
            "GEOIP,LAN,DIRECT,no-resolve",
            "GEOIP,CN,DIRECT",
            "MATCH,🚀 节点选择",
        ],
    }

    standalone_yaml = yaml.safe_dump(standalone_obj, allow_unicode=True, sort_keys=False)
    standalone_yaml = re.sub(r"(short-id:\s*)([^\s'\"]+)", r'\1"\2"', standalone_yaml)
    standalone_path = os.path.join(args.out_dir, "standalone-clash.yaml")
    with open(standalone_path, "w", encoding="utf-8") as f:
        f.write(standalone_yaml)

    snippet_nodes = ([relay_node] if relay_node else []) + direct_nodes
    snippet_yaml = yaml.safe_dump({"proxies": snippet_nodes}, allow_unicode=True, sort_keys=False)
    snippet_yaml = re.sub(r"(short-id:\s*)([^\s'\"]+)", r'\1"\2"', snippet_yaml)
    snippet_path = os.path.join(args.out_dir, "proxies-snippet.yaml")
    with open(snippet_path, "w", encoding="utf-8") as f:
        f.write(snippet_yaml)

    js_content = generate_verge_js(
        host=host,
        relay_node=relay_node,
        direct_nodes=direct_nodes,
        include_direct_when_relayed=include_direct,
        node_prefix=args.node_prefix,
        relay_group=args.relay_group,
        lock_group=args.lock_group,
        preset=args.preset,
        extra_domains=args.extra_domain,
        extra_cidrs=args.extra_cidr,
    )
    js_path = os.path.join(args.out_dir, "verge-override-script.js")
    with open(js_path, "w", encoding="utf-8") as f:
        f.write(js_content)

    print(f"[OK] Generated:\n - {standalone_path}\n - {snippet_path}\n - {js_path}")

    if args.apply_verge_script:
        verge_dir = args.verge_dir or default_verge_dir()
        target_js = os.path.join(verge_dir, "profiles", "Script.js")
        if os.path.exists(target_js):
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            bak_path = f"{target_js}.bak.{ts}"
            shutil.copy2(target_js, bak_path)
            print(f"[OK] Backed up existing Script.js -> {bak_path}")
        with open(target_js, "w", encoding="utf-8") as f:
            f.write(js_content)
        print(f"[OK] Applied script to {target_js} (open Global Script in Clash Verge Rev and click Save to reload).")

    return 0


def check_windows_adapters_and_persistence(verge_dir: str) -> None:
    """Print helpful reboot-persistence and conflicting-VPN diagnostics on Windows."""
    verge_yaml = os.path.join(verge_dir, "verge.yaml")
    if os.path.exists(verge_yaml):
        with open(verge_yaml, "r", encoding="utf-8") as f:
            vcfg = yaml.safe_load(f) or {}
        print(
            f"Persistence (verge.yaml): enable_tun_mode={vcfg.get('enable_tun_mode')}, "
            f"enable_auto_launch={vcfg.get('enable_auto_launch')}, "
            f"enable_system_proxy={vcfg.get('enable_system_proxy')}"
        )

    if os.name == "nt":
        ps_cmd = (
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | "
            "ForEach-Object { \"$($_.Name) | $($_.InterfaceDescription)\" }"
        )
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            check=False,
        )
        adapters = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if adapters:
            print("Active adapters:")
            for ad in adapters:
                print(f" - {ad}")
                low = ad.lower()
                if any(k in low for k in ("vpn", "wireguard", "openvpn", "nordlynx", "zerotier")) and "meta" not in low:
                    print(f"   [WARN] Third-party VPN adapter detected ({ad}); disconnect it when using Clash to prevent leaks/conflicts.")


def cmd_verify(args: argparse.Namespace) -> int:
    verge_dir = args.verge_dir or default_verge_dir()
    secret = args.secret or read_pipe_secret(verge_dir)
    pipe = resolve_pipe_path(args.pipe, verge_dir)
    print(f"Using Mihomo pipe: {pipe}")

    _, cfg_body = pipe_request(pipe, "GET", "/configs", secret)
    cfg = json.loads(cfg_body)
    print(
        f"mode={cfg.get('mode')}, tun.enable={cfg.get('tun', {}).get('enable')}, "
        f"sniffing={cfg.get('sniffing')}, mixed-port={cfg.get('mixed-port')}"
    )

    _, px_body = pipe_request(pipe, "GET", "/proxies", secret)
    proxies = json.loads(px_body).get("proxies", {})
    if args.lock_group in proxies:
        print(f"{args.lock_group} -> now={proxies[args.lock_group].get('now')} (all={proxies[args.lock_group].get('all')})")
    else:
        raise RuntimeError(f"Lock group '{args.lock_group}' not loaded yet in Mihomo.")

    if args.relay_group in proxies:
        relay_now = proxies[args.relay_group].get("now", "")
        print(f"{args.relay_group} -> now={relay_now}")
        if relay_now and not re.search(r"iepl|iplc", relay_now, re.IGNORECASE):
            print(
                f"[NOTE] Relay node '{relay_now}' does not contain IEPL/IPLC in its name. "
                "Exit IP is still strictly locked, but picking an IEPL node improves latency/stability."
            )

    _, rules_body = pipe_request(pipe, "GET", "/rules", secret)
    rules = json.loads(rules_body).get("rules", [])
    top_locked = [r for r in rules[:20] if r.get("proxy") == args.lock_group]
    print(f"Top rules loaded: total={len(rules)}, top-20 targeting '{args.lock_group}'={len(top_locked)}")

    for name, info in proxies.items():
        if name.startswith(args.node_prefix) and not info.get("all"):
            q = "/proxies/" + urllib.parse.quote(name, safe="") + "/delay?timeout=8000&url=https://www.gstatic.com/generate_204"
            st, bd = pipe_request(pipe, "GET", q, secret)
            print(f"Delay {name}: {st} {bd.strip()}")

    trace_urls = [args.trace_url]
    for extra_url in args.extra_trace_url:
        if extra_url not in trace_urls:
            trace_urls.append(extra_url)
    if args.check_claude_api and "https://api.anthropic.com/cdn-cgi/trace" not in trace_urls:
        trace_urls.append("https://api.anthropic.com/cdn-cgi/trace")

    for url in trace_urls:
        proc = subprocess.run(
            ["curl.exe", "-s", "--max-time", "12", url],
            capture_output=True,
            text=True,
            check=False,
        )
        interesting = [ln for ln in proc.stdout.splitlines() if ln.startswith(("h=", "ip=", "loc=", "colo="))]
        print(f"Trace [{url}]: " + (", ".join(interesting) if interesting else proc.stdout.strip()[:200]))
        if f"ip={args.expected_ip}" not in proc.stdout:
            raise RuntimeError(f"Expected ip={args.expected_ip} from {url}, got:\n{proc.stdout}")

    check_windows_adapters_and_persistence(verge_dir)
    print(f"[OK] Exit IP strictly verified across {len(trace_urls)} endpoint(s): {args.expected_ip}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Clash Verge Rev (Mihomo) relay landing & leak-protection helper.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser("probe", help="Auto-detect whether an endpoint is SSH (Linux VPS) or SOCKS5/HTTP static proxy.")
    p_probe.add_argument("--endpoint", required=True, help="Target IP, IP:PORT, IP:PORT:USER:PASS, or scheme://user:pass@host:port")
    p_probe.add_argument("--timeout", type=float, default=6.0, help="TCP probe timeout in seconds")
    p_probe.set_defaults(func=cmd_probe)

    p_tun = sub.add_parser("tun-exclude", help="Exclude landing IP from Clash TUN routing without disabling TUN.")
    p_tun.add_argument("--ip", required=True, help="Landing server public IP to exclude")
    p_tun.add_argument("--verge-dir", help="Clash Verge Rev config directory")
    p_tun.add_argument("--pipe", default="auto", help="Mihomo named pipe path (default: auto-discover)")
    p_tun.add_argument("--secret", help="Mihomo controller secret")
    p_tun.add_argument("--enable-tun", action="store_true", help="Also ensure tun.enable=true when live-patching")
    p_tun.add_argument("--test-port", type=int, default=22, help="Direct TCP test port after patching (0 to skip)")
    p_tun.set_defaults(func=cmd_tun_exclude)

    p_gen = sub.add_parser("generate", help="Generate Clash standalone YAML, snippet, and Verge JS extension.")
    p_gen.add_argument("--deploy-json", help="JSON produced by deploy_singbox_vps.py (VPS mode)")
    p_gen.add_argument("--static-proxy", help="Static proxy spec: IP:PORT:USER:PASS or socks5://user:pass@host:port")
    p_gen.add_argument("--static-proxy-type", choices=["auto", "socks5", "http"], default="auto", help="Static proxy protocol")
    p_gen.add_argument("--static-udp", choices=["true", "false"], default="true", help="Enable UDP for static SOCKS5 proxy")
    p_gen.add_argument("--include-direct-fallback", action="store_true", help="Static proxy mode: also include direct node alongside relay node")
    p_gen.add_argument("--omit-direct", action="store_true", help="VPS mode: omit direct VLESS/Hy2 fallback nodes when relay exists")
    p_gen.add_argument("--out-dir", required=True, help="Output directory for generated files")
    p_gen.add_argument("--node-prefix", default="🇺🇸 VPS", help="Prefix for generated node names")
    p_gen.add_argument("--relay-group", default="✈️ 前置中转", help="Relay selector group name")
    p_gen.add_argument("--lock-group", default="🤖 Claude", help="Fail-closed target lock group name")
    p_gen.add_argument("--preset", choices=["claude", "none"], default="claude", help="Domain/CIDR lock preset")
    p_gen.add_argument("--extra-domain", action="append", default=[], help="Additional DOMAIN-SUFFIX to lock")
    p_gen.add_argument("--extra-cidr", action="append", default=[], help="Additional IP-CIDR/IP-CIDR6 to lock")
    p_gen.add_argument("--apply-verge-script", action="store_true", help="Write directly to Clash Verge Script.js (with backup)")
    p_gen.add_argument("--verge-dir", help="Clash Verge Rev config directory")
    p_gen.set_defaults(func=cmd_generate)

    p_ver = sub.add_parser("verify", help="Verify Mihomo state, rules, node delays, and live trace exit IPs.")
    p_ver.add_argument("--expected-ip", required=True, help="Expected landing exit IP")
    p_ver.add_argument("--trace-url", default="https://claude.ai/cdn-cgi/trace", help="Primary trace endpoint URL")
    p_ver.add_argument("--extra-trace-url", action="append", default=[], help="Additional trace URL(s) to verify")
    p_ver.add_argument("--check-claude-api", action="store_true", help="Also verify https://api.anthropic.com/cdn-cgi/trace (Claude Code)")
    p_ver.add_argument("--lock-group", default="🤖 Claude", help="Lock group name to inspect")
    p_ver.add_argument("--relay-group", default="✈️ 前置中转", help="Relay group name to inspect")
    p_ver.add_argument("--node-prefix", default="🇺🇸 VPS", help="Node name prefix for delay checks")
    p_ver.add_argument("--verge-dir", help="Clash Verge Rev config directory")
    p_ver.add_argument("--pipe", default="auto", help="Mihomo named pipe path (default: auto-discover)")
    p_ver.add_argument("--secret", help="Mihomo controller secret")
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
