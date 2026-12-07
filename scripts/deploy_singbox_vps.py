"""Deploy a lightweight sing-box server (VLESS-REALITY, Hysteria2, SS2022) on a Linux VPS."""

import argparse
import json
import os
import re
import secrets
import socket
import string
import sys
import paramiko


def run_ssh(client: paramiko.SSHClient, cmd: str, check: bool = True, timeout: int = 120):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    rc = stdout.channel.recv_exit_status()
    if check and rc != 0:
        raise RuntimeError(f"Remote command failed (rc={rc}): {cmd}\nSTDOUT:\n{out}\nSTDERR:\n{err}")
    return rc, out.strip(), err.strip()


def install_pubkey(client: paramiko.SSHClient, pubkey_path: str) -> None:
    with open(pubkey_path, "r", encoding="utf-8") as f:
        parts = f.read().strip().split()
    if len(parts) < 2:
        raise ValueError(f"Invalid SSH public key format in {pubkey_path}")
    pubkey_clean = f"{parts[0]} {parts[1]} vps-clash-landing"
    key_b64 = parts[1]

    run_ssh(
        client,
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys",
    )
    _, existing, _ = run_ssh(client, "cat ~/.ssh/authorized_keys", check=False)
    if key_b64 not in existing:
        sftp = client.open_sftp()
        try:
            home_dir = run_ssh(client, "printf '%s' \"$HOME\"")[1]
            auth_path = f"{home_dir}/.ssh/authorized_keys"
            with sftp.open(auth_path, "a") as rf:
                if existing and not existing.endswith("\n"):
                    rf.write("\n")
                rf.write(pubkey_clean + "\n")
        finally:
            sftp.close()


def select_reality_sni(client: paramiko.SSHClient, forced_sni: str | None) -> str:
    if forced_sni:
        return forced_sni
    candidates = [
        "www.microsoft.com",
        "addons.mozilla.org",
        "www.apple.com",
        "itunes.apple.com",
    ]
    for cand in candidates:
        _, out, _ = run_ssh(
            client,
            f"timeout 8 openssl s_client -connect {cand}:443 -servername {cand} -tls1_3 -alpn h2 </dev/null 2>/dev/null || true",
            check=False,
        )
        if "TLSv1.3" in out and "ALPN protocol: h2" in out:
            return cand
    raise RuntimeError("No default REALITY SNI candidate passed TLSv1.3 + ALPN h2 verification.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Deploy lightweight sing-box (VLESS+Vision+REALITY, Hysteria2, SS2022) on an Ubuntu/Debian VPS."
    )
    parser.add_argument("--host", required=True, help="VPS public IPv4/hostname")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22)")
    parser.add_argument("--user", default="root", help="SSH username (default: root)")
    parser.add_argument("--password", help="SSH password (prefer --password-env or --key-file)")
    parser.add_argument("--password-env", help="Environment variable holding the SSH password")
    parser.add_argument("--key-file", help="Path to SSH private key")
    parser.add_argument("--install-pubkey", help="Optional SSH public key to install into authorized_keys")
    parser.add_argument("--vless-port", type=int, default=443, help="VLESS REALITY TCP port (default: 443)")
    parser.add_argument("--hy2-port", type=int, default=20883, help="Hysteria2 UDP port (default: 20883)")
    parser.add_argument("--ss2022-port", type=int, default=20884, help="Shadowsocks-2022 relay TCP/UDP port (default: 20884)")
    parser.add_argument("--sni", help="Override REALITY SNI target (default: auto-detect TLSv1.3+h2)")
    parser.add_argument("--hy2-sni", default="bing.com", help="Self-signed CN/SNI for Hysteria2 (default: bing.com)")
    parser.add_argument("--output-json", required=True, help="Path to save non-sensitive client parameters JSON")
    args = parser.parse_args()

    password = args.password or (os.environ.get(args.password_env) if args.password_env else None)
    if not password and not args.key_file:
        parser.error("Provide at least one of --password, --password-env, or --key-file.")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    print(f"[1/7] Connecting to {args.host}:{args.port} as {args.user}...")
    try:
        connect_kwargs = {
            "hostname": args.host,
            "port": args.port,
            "username": args.user,
            "timeout": 15,
        }
        if args.key_file:
            connect_kwargs["key_filename"] = args.key_file
        else:
            connect_kwargs["password"] = password
            connect_kwargs["look_for_keys"] = False
            connect_kwargs["allow_agent"] = False
        client.connect(**connect_kwargs)
    except Exception as exc:
        raise RuntimeError(
            f"SSH connection failed ({exc}). If Clash TUN mode is active locally, add {args.host}/32 to route-exclude-address first."
        ) from exc

    try:
        if args.install_pubkey:
            install_pubkey(client, args.install_pubkey)
            print("[1/7] SSH public key installed.")

        # 2. Inspect VPS environment
        arch_raw = run_ssh(client, "uname -m")[1]
        os_rel = run_ssh(client, "grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release || true")[1]
        avail_mb = int(run_ssh(client, "df -BM --output=avail / | tail -n 1 | tr -dc '0-9'")[1])
        ss_before = run_ssh(client, "ss -tulpn")[1]
        ufw_status = run_ssh(
            client,
            "if command -v ufw >/dev/null 2>&1; then ufw status; else echo 'ufw not installed'; fi",
        )[1]

        if avail_mb < 200:
            raise RuntimeError(f"Insufficient disk space on /: {avail_mb} MB")

        for check_port in (args.vless_port, args.ss2022_port):
            for line in ss_before.splitlines():
                if re.search(rf":{check_port}\b", line) and "sing-box" not in line:
                    raise RuntimeError(f"Port {check_port} is already occupied by another process: {line}")

        print(f"[2/7] Arch={arch_raw}, Avail={avail_mb}MB")

        # 3. Enable TCP BBR + fq and configure ufw if active
        sftp = client.open_sftp()
        try:
            with sftp.open("/etc/sysctl.d/99-bbr.conf", "w") as rf:
                rf.write("net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n")
        finally:
            sftp.close()
        run_ssh(client, "sysctl --system >/dev/null")
        cc_after = run_ssh(client, "sysctl -n net.ipv4.tcp_congestion_control")[1]
        print(f"[3/7] TCP congestion control: {cc_after}")

        if "Status: active" in ufw_status:
            run_ssh(
                client,
                f"ufw allow {args.port}/tcp && ufw allow {args.vless_port}/tcp && ufw allow {args.hy2_port}/udp && ufw allow {args.ss2022_port}/tcp && ufw allow {args.ss2022_port}/udp",
            )
            ufw_status = run_ssh(client, "ufw status")[1]
            print("[3/7] UFW rules updated.")

        # 4. Select REALITY SNI target
        sni_target = select_reality_sni(client, args.sni)
        print(f"[4/7] REALITY SNI target: {sni_target}")

        # 5. Install official sing-box .deb
        if arch_raw == "x86_64":
            deb_arch = "amd64"
        elif arch_raw in ("aarch64", "arm64"):
            deb_arch = "arm64"
        else:
            raise RuntimeError(f"Unsupported architecture: {arch_raw}")

        py_dl_cmd = (
            "python3 -c \""
            "import json, urllib.request, re; "
            "req = urllib.request.Request('https://api.github.com/repos/SagerNet/sing-box/releases/latest', headers={'User-Agent': 'curl/8.0'}); "
            "data = json.loads(urllib.request.urlopen(req, timeout=20).read().decode()); "
            f"pat = re.compile(r'linux_{deb_arch}\\.deb$'); "
            "urls = [a['browser_download_url'] for a in data['assets'] if pat.search(a['name']) and 'musl' not in a['name'] and 'legacy' not in a['name']]; "
            "print(urls[0])"
            "\""
        )
        deb_url = run_ssh(client, py_dl_cmd, timeout=30)[1].strip()
        if not deb_url.startswith("https://"):
            raise RuntimeError(f"Unexpected release URL: {deb_url}")
        print(f"[5/7] Installing {deb_url} ...")
        run_ssh(
            client,
            f"curl -fsSL -o /tmp/sing-box.deb '{deb_url}' && dpkg -i /tmp/sing-box.deb && rm -f /tmp/sing-box.deb",
            timeout=120,
        )
        sb_version_line = run_ssh(client, "sing-box version")[1].splitlines()[0].strip()
        sb_unit = run_ssh(client, "systemctl cat sing-box", check=False)[1]
        user_match = re.search(r"(?m)^User=(.+)$", sb_unit)
        svc_user = user_match.group(1).strip() if user_match else "root"
        print(f"[5/7] Installed: {sb_version_line} (User={svc_user})")

        # 6. Generate credentials, certs, and config.json
        uuid_val = run_ssh(client, "sing-box generate uuid")[1].strip()
        kp_out = run_ssh(client, "sing-box generate reality-keypair")[1]
        priv_match = re.search(r"PrivateKey:\s*(\S+)", kp_out)
        pub_match = re.search(r"PublicKey:\s*(\S+)", kp_out)
        if not priv_match or not pub_match:
            raise RuntimeError(f"Failed to parse reality-keypair output: {kp_out}")
        private_key = priv_match.group(1)
        public_key = pub_match.group(1)
        short_id = run_ssh(client, "sing-box generate rand --hex 4")[1].strip()
        ss2022_password = run_ssh(client, "sing-box generate rand --base64 16")[1].strip()

        alphabet = string.ascii_letters + string.digits
        hy2_password = "".join(secrets.choice(alphabet) for _ in range(20))

        run_ssh(client, "mkdir -p /etc/sing-box")
        existing_etc = run_ssh(client, "ls -1 /etc/sing-box || true", check=False)[1]
        for fname in existing_etc.splitlines():
            fname = fname.strip()
            if fname.endswith(".json") and fname != "config.json":
                run_ssh(client, f"mv '/etc/sing-box/{fname}' '/etc/sing-box/{fname}.bak'")

        run_ssh(
            client,
            "openssl ecparam -name prime256v1 -genkey -noout -out /etc/sing-box/hy2.key && chmod 600 /etc/sing-box/hy2.key",
        )
        run_ssh(
            client,
            f'openssl req -new -x509 -days 3650 -key /etc/sing-box/hy2.key -out /etc/sing-box/hy2.crt -subj "/CN={args.hy2_sni}"',
        )

        config_obj = {
            "log": {"level": "info", "timestamp": True},
            "inbounds": [
                {
                    "type": "vless",
                    "tag": "vless-reality-in",
                    "listen": "::",
                    "listen_port": args.vless_port,
                    "users": [{"uuid": uuid_val, "flow": "xtls-rprx-vision"}],
                    "tls": {
                        "enabled": True,
                        "server_name": sni_target,
                        "reality": {
                            "enabled": True,
                            "handshake": {"server": sni_target, "server_port": 443},
                            "private_key": private_key,
                            "short_id": [short_id],
                        },
                    },
                },
                {
                    "type": "hysteria2",
                    "tag": "hy2-in",
                    "listen": "::",
                    "listen_port": args.hy2_port,
                    "users": [{"password": hy2_password}],
                    "tls": {
                        "enabled": True,
                        "alpn": ["h3"],
                        "certificate_path": "/etc/sing-box/hy2.crt",
                        "key_path": "/etc/sing-box/hy2.key",
                    },
                },
                {
                    "type": "shadowsocks",
                    "tag": "ss2022-relay-in",
                    "listen": "::",
                    "listen_port": args.ss2022_port,
                    "method": "2022-blake3-aes-128-gcm",
                    "password": ss2022_password,
                },
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
        }

        sftp = client.open_sftp()
        try:
            with sftp.open("/etc/sing-box/config.json", "w") as rf:
                rf.write(json.dumps(config_obj, indent=2) + "\n")
        finally:
            sftp.close()

        run_ssh(client, "chmod 600 /etc/sing-box/config.json")
        if svc_user and svc_user != "root":
            run_ssh(
                client,
                f"chown {svc_user}:{svc_user} /etc/sing-box/hy2.key /etc/sing-box/hy2.crt /etc/sing-box/config.json",
            )

        run_ssh(client, "sing-box check -c /etc/sing-box/config.json")
        run_ssh(client, "systemctl daemon-reload && systemctl enable --now sing-box && systemctl restart sing-box && sleep 2")
        is_active = run_ssh(client, "systemctl is-active sing-box")[1]
        ss_sb = run_ssh(client, "ss -tulpn | grep sing-box || true")[1]
        df_after = run_ssh(client, "df -h /")[1]
        free_after = run_ssh(client, "free -m")[1]
        print(f"[6/7] sing-box status: {is_active}")
        print(ss_sb)
    finally:
        client.close()

    # 7. External TCP port checks from local host
    reachability = {}
    for label, port in (("vless_tcp", args.vless_port), ("ss2022_tcp", args.ss2022_port)):
        try:
            with socket.create_connection((args.host, port), timeout=5):
                reachability[label] = {"ok": True, "error": ""}
        except Exception as exc:
            reachability[label] = {"ok": False, "error": str(exc)}

    result = {
        "host": args.host,
        "arch": arch_raw,
        "os": os_rel,
        "sing_box_version": sb_version_line,
        "service_user": svc_user,
        "is_active": is_active,
        "bbr_status": cc_after,
        "ufw_status": ufw_status,
        "vless_port": args.vless_port,
        "sni_target": sni_target,
        "uuid": uuid_val,
        "public_key": public_key,
        "short_id": short_id,
        "hy2_port": args.hy2_port,
        "hy2_sni": args.hy2_sni,
        "hy2_password": hy2_password,
        "ss2022_port": args.ss2022_port,
        "ss2022_method": "2022-blake3-aes-128-gcm",
        "ss2022_password": ss2022_password,
        "ss_sing_box": ss_sb,
        "df_after": df_after,
        "free_after": free_after,
        "reachability": reachability,
    }

    out_dir = os.path.dirname(os.path.abspath(args.output_json))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.output_json, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"[7/7] Saved client parameters to {args.output_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
