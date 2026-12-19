#!/usr/bin/env python3
"""VPN Gate daily residential-IP picker.

Fetches the public VPN Gate server list, verifies each candidate IP with
multiple independent signals (hosting/mobile flags, ISP/ASN identity,
reverse DNS, and cross-source country agreement for "native"判定),
ranks the survivors, and sends the daily shortlist to Telegram together
with ready-to-use .ovpn files and a Mihomo (Clash Meta) openvpn snippet
for chain-proxy (dialer-proxy) use.

Standard library only. Secrets come from environment variables:
  TG_BOT_TOKEN, TG_CHAT_ID   (GitHub Actions Secrets)
Optional tuning via environment: TOP_N, CHECK_LIMIT, COUNTRIES,
MAX_PER_COUNTRY, MAX_PER_ASN, MIN_SPEED_MBPS, MAX_PING_MS, MAX_SESSIONS.
"""

from __future__ import annotations

import argparse
import base64
import csv
import html
import io
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

UA = {"User-Agent": "Mozilla/5.0 (vpngate-residential-daily)"}
DEFAULT_SOURCES = [
    "https://www.vpngate.net/api/iphone/",
    # Public mirror of the same official CSV, used only if the origin fails.
    "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
]

# ISP/ASN/PTR keywords that mean datacenter / hosting / academic, not home broadband.
DATACENTER_KEYWORDS = [
    "amazon", "aws", "google cloud", "microsoft", "azure", "oracle cloud",
    "alibaba", "tencent", "digitalocean", "vultr", "linode", "akamai",
    "hetzner", "ovh", "scaleway", "contabo", "hostinger", "godaddy",
    "cloudflare", "fastly", "m247", "datacamp", "leaseweb", "choopa",
    "quadranet", "colocrossing", "psychz", "hostwinds", "kamatera",
    "upcloud", "gcore", "bunny", "cdn77", "datacenter", "data center",
    "hosting", "vps", "dedicated server", "server hosting", "cloud server",
    "university", "academic", "college", "institute of technology",
    "research network", "tsukuba",
]
# Keywords / known carriers that suggest a residential access network.
RESIDENTIAL_KEYWORDS = [
    "telecom", "broadband", "cable", "fiber", "fibre", "ftth", "dsl",
    "internet service", "korea telecom", "sk broadband", "lg uplus",
    "lg u+", "ntt", "softbank", "kddi", "chunghwa", "hinet", "singtel",
    "starhub", "pldt", "globe telecom", "viettel", "vnpt", "fpt telecom",
    "true internet", "ais fibre", "deutsche telekom", "vodafone",
    "orange", "virgin media", "comcast", "charter", "spectrum", "cox",
    "at&t", "verizon", "rogers", "bell canada", "telus", "movistar",
    "telefonica", "telefónica", "tim ", "wind tre", "kpn", "ziggo",
    "telstra", "optus", "tpg", "iiinet", "spark nz", "etisalat",
    "du telecom", "stc", "mobily", "turkcell", "turk telekom",
    "rostelecom", "mts", "beeline", "kyivstar", "lifecell",
    "china telecom", "china unicom", "china mobile", "hkt", "hkbn",
    "pccw", "maxis", "celcom", "digi", "time dotcom", "unifi",
    "indihome", "telkom indonesia", "myrepublic", "viewqwest",
]
PTR_RESIDENTIAL = [
    "dynamic", "dsl", "pool", "broadband", "cable", "fiber", "fibre",
    "ftth", "pppoe", "dhcp", "residential", "cust", "home", "dialup",
    "adsl", "vdsl", "gpon", "ont", "cm-", "cpe",
]
PTR_DATACENTER = [
    "ec2", "compute", "vps", "cloud", "dedicated", "server", "hosting",
    "datacenter", "colo", "hypervisor",
]


def env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def http_post_json(url: str, payload, timeout: int = 60):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={**UA, "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


# ---------------------------------------------------------------- VPN Gate
def parse_vpngate_csv(text: str) -> list[dict]:
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith("*")]
    if not lines:
        return []
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for raw in reader:
        row = {(k or "").lstrip("#"): (v or "").strip() for k, v in raw.items() if k}
        if not row.get("IP"):
            continue
        for key in ("Score", "Ping", "Speed", "NumVpnSessions", "Uptime"):
            try:
                row[key] = float(row.get(key) or 0)
            except ValueError:
                row[key] = 0.0
        rows.append(row)
    return rows


def fetch_servers(input_path: str | None) -> tuple[list[dict], str]:
    if input_path:
        return parse_vpngate_csv(Path(input_path).read_text(encoding="utf-8", errors="ignore")), input_path
    sources = [s.strip() for s in os.environ.get("VPNGATE_URLS", "").split(",") if s.strip()] or DEFAULT_SOURCES
    errors = []
    for url in sources:
        try:
            rows = parse_vpngate_csv(http_get(url, timeout=90).decode("utf-8", "ignore"))
            if len(rows) >= 20:
                return rows, url
            errors.append(f"{url}: only {len(rows)} rows")
        except Exception as e:  # noqa: BLE001 - report and try next source
            errors.append(f"{url}: {e!r}")
    raise RuntimeError("VPN Gate list fetch failed: " + "; ".join(errors))


def parse_ovpn(cfg_b64: str) -> dict:
    try:
        cfg = base64.b64decode(cfg_b64).decode("utf-8", "ignore")
    except Exception:
        return {"raw": "", "proto": "", "port": 0}
    info: dict = {"raw": cfg, "proto": "", "port": 0, "remote": ""}
    for tag in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
        if m:
            info[tag] = m.group(1).strip()
    for line in cfg.splitlines():
        parts = line.strip().split()
        if not parts or parts[0].startswith(("#", ";", "<")):
            continue
        key, rest = parts[0].lower(), parts[1:]
        if key == "proto" and rest:
            info["proto"] = rest[0].lower().replace("-client", "")
        elif key == "remote" and len(rest) >= 2:
            info["remote"] = rest[0]
            try:
                info["port"] = int(rest[1])
            except ValueError:
                pass
            if len(rest) >= 3:
                info["proto"] = rest[2].lower().replace("-client", "")
        elif key in ("cipher", "auth", "data-ciphers", "key-direction", "comp-lzo") and rest:
            info[key] = rest[0]
    return info


def prefilter(rows: list[dict]) -> list[dict]:
    countries = {c.strip().upper() for c in os.environ.get("COUNTRIES", "").split(",") if c.strip()}
    min_speed = env_int("MIN_SPEED_MBPS", 10) * 1_000_000
    max_ping = env_int("MAX_PING_MS", 350)
    max_sessions = env_int("MAX_SESSIONS", 220)
    best_by_ip: dict[str, dict] = {}
    for r in rows:
        if countries and r.get("CountryShort", "").upper() not in countries:
            continue
        if not (0 < r["Ping"] <= max_ping) or r["Speed"] < min_speed:
            continue
        if r["NumVpnSessions"] > max_sessions or r["Score"] <= 0:
            continue
        operator = (r.get("Operator") or "").lower()
        if "academic" in operator or "university" in operator:
            continue
        if r.get("HostName", "").startswith("public-vpn-"):
            continue  # Tsukuba academic relays, not home broadband
        prev = best_by_ip.get(r["IP"])
        if prev is None or r["Score"] > prev["Score"]:
            best_by_ip[r["IP"]] = r
    cands = list(best_by_ip.values())
    for c in cands:
        c["ovpn"] = parse_ovpn(c.get("OpenVPN_ConfigData_Base64", ""))
    # Preliminary quality: VPN Gate score, speed, ping, load; TCP preferred
    # because chain-proxy (dialer-proxy) needs a TCP connection to the server.
    def quality(c: dict) -> float:
        q = math.log10(c["Score"] + 1) * 10
        q += min(c["Speed"] / 1e6, 200) / 10
        q += max(0.0, 30 - c["Ping"] / 10)
        q -= min(c["NumVpnSessions"], 200) / 20
        # TCP/UDP 一视同仁：UDP 节点前置支持 UDP 转发时同样能链式
        return q

    cands.sort(key=quality, reverse=True)
    return cands[: env_int("CHECK_LIMIT", 60)]


# ------------------------------------------------------------- IP checking
def check_ip_api(ips: list[str]) -> dict[str, dict]:
    """ip-api.com batch: hosting / mobile / proxy flags + ISP/ASN/country."""
    fields = "status,countryCode,city,isp,org,as,proxy,hosting,mobile,query"
    out: dict[str, dict] = {}
    for start in range(0, len(ips), 50):
        chunk = ips[start : start + 50]
        payload = [{"query": ip, "fields": fields} for ip in chunk]
        for attempt in range(2):
            try:
                for r in http_post_json("http://ip-api.com/batch", payload, timeout=60):
                    if r.get("status") == "success":
                        out[r["query"]] = r
                break
            except Exception as e:  # noqa: BLE001
                print(f"ip-api batch {start} attempt {attempt} failed: {e!r}", file=sys.stderr)
                time.sleep(3)
    if len(out) < len(ips) // 2:
        # Fallback: single queries for the missing ones (rate-limit friendly).
        for ip in ips:
            if ip in out:
                continue
            try:
                r = json.loads(http_get(f"http://ip-api.com/json/{ip}?fields={fields}", timeout=20))
                if r.get("status") == "success":
                    out[ip] = r
            except Exception:
                pass
            time.sleep(1.4)
            if len(out) >= 45:
                break
    return out


def check_ipwho(ip: str) -> dict:
    try:
        r = json.loads(http_get(f"https://ipwho.is/{ip}", timeout=20))
        if r.get("success"):
            conn = r.get("connection") or {}
            return {
                "country": (r.get("country_code") or "").upper(),
                "city": r.get("city") or "",
                "isp": conn.get("isp") or "",
                "org": conn.get("org") or "",
                "asn": conn.get("asn"),
                "domain": conn.get("domain") or "",
            }
    except Exception:
        pass
    return {}


def reverse_dns(ip: str) -> str:
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            return ex.submit(socket.gethostbyaddr, ip).result(timeout=4)[0].lower()
    except (FutTimeout, OSError, Exception):  # noqa: BLE001
        return ""


def contains_any(text: str, keywords: list[str]) -> str:
    text = text.lower()
    for kw in keywords:
        if kw in text:
            return kw
    return ""


def classify(node: dict) -> dict:
    """Grade a node: A = verified home-broadband + native, B = likely, X = reject."""
    api = node.get("ipapi") or {}
    who = node.get("ipwho") or {}
    ptr = node.get("ptr") or ""
    isp_text = " ".join(
        str(x) for x in [api.get("isp"), api.get("org"), api.get("as"),
                          who.get("isp"), who.get("org"), who.get("domain")]
    ).lower()
    reasons: list[str] = []
    confidence = 0

    dc_kw = contains_any(isp_text, DATACENTER_KEYWORDS) or contains_any(ptr, PTR_DATACENTER)
    if dc_kw:
        return {"grade": "X", "confidence": 0, "reasons": [f"机房/机构特征: {dc_kw}"]}
    if api.get("hosting") is True:
        return {"grade": "X", "confidence": 0, "reasons": ["ip-api 判定 hosting=机房IP"]}
    if api.get("mobile") is True:
        return {"grade": "X", "confidence": 0, "reasons": ["移动网络IP，非固定家宽"]}

    vg_country = (node.get("CountryShort") or "").upper()
    api_country = (api.get("countryCode") or "").upper()
    who_country = (who.get("country") or "").upper()
    known = [c for c in (api_country, who_country) if c]
    if known and vg_country and any(c != vg_country for c in known):
        return {"grade": "X", "confidence": 0,
                "reasons": [f"国家不一致(VPN Gate {vg_country} / 检测 {','.join(known)})，疑似广播IP，非原生"]}
    if len(known) == 2 and api_country == who_country == vg_country:
        confidence += 30
        reasons.append("原生判定: VPN Gate 与两家IP库国家一致")
    elif known and known[0] == vg_country:
        confidence += 18
        reasons.append("原生判定: 与IP库国家一致(单源)")

    if api.get("hosting") is False:
        confidence += 30
        reasons.append("ip-api hosting=false 非机房")
    if api.get("mobile") is False:
        confidence += 5
    res_kw = contains_any(isp_text, RESIDENTIAL_KEYWORDS)
    if res_kw:
        confidence += 20
        reasons.append(f"运营商为宽带接入商({res_kw})")
    ptr_kw = contains_any(ptr, PTR_RESIDENTIAL)
    if ptr_kw:
        confidence += 12
        reasons.append(f"反向解析含家宽特征({ptr_kw})")
    if api.get("proxy") is False:
        confidence += 5
        reasons.append("未被标记为代理IP")
    elif api.get("proxy") is True:
        reasons.append("已被标记为VPN/代理出口(VPN Gate 节点常见，不单独否决)")

    if "cgn" in ptr or ".nat." in ptr or "nat-" in ptr:
        reasons.append("运营商 CGNAT 共享出口（仍为家宽，出口IP与邻居共享）")
    # A 级必须有明确的家宽证据（宽带运营商或家宽 PTR），
    # 仅靠 hosting=false + 国家一致最高只能到 B 级。
    if api.get("hosting") is False and confidence >= 65 and (res_kw or ptr_kw):
        grade = "A"
    elif confidence >= 45:
        grade = "B"
    else:
        grade = "X"
        reasons.append("家宽证据不足")
    return {"grade": grade, "confidence": min(confidence, 100), "reasons": reasons}


def final_score(node: dict) -> float:
    q = math.log10(node["Score"] + 1) * 10
    q += min(node["Speed"] / 1e6, 200) / 10
    q += max(0.0, 30 - node["Ping"] / 10)
    q -= min(node["NumVpnSessions"], 200) / 20
    q += min(node["Uptime"] / 86_400_000, 30) / 3  # uptime ms -> days, capped
    q += 6 if node["ovpn"].get("proto") == "udp" else 0  # UDP 通常更快，给一点加成
    q += node["verdict"]["confidence"] / 2
    q += 15 if node["verdict"]["grade"] == "A" else 0
    if node.get("delay_ms"):
        q += max(0.0, 40 - node["delay_ms"] / 25)
    return q


def select(nodes: list[dict], top_n: int) -> list[dict]:
    max_country = env_int("MAX_PER_COUNTRY", 3)
    max_asn = env_int("MAX_PER_ASN", 2)
    picked, per_country, per_asn = [], Counter(), Counter()
    ranked = sorted(nodes, key=final_score, reverse=True)
    # Reserve up to 15 slots for UDP exits so TCP volume cannot crowd
    # them out entirely; the rest fill by score as before.
    udp_ranked = [n for n in ranked if n["ovpn"].get("proto") == "udp"][:15]
    ordered = udp_ranked + [n for n in ranked if n not in udp_ranked]
    for n in ordered:
        country = (n.get("CountryShort") or "?").upper()
        asn = str((n.get("ipapi") or {}).get("as") or (n.get("ipwho") or {}).get("asn") or n["IP"])
        if per_country[country] >= max_country or per_asn[asn] >= max_asn:
            continue
        picked.append(n)
        per_country[country] += 1
        per_asn[asn] += 1
        if len(picked) >= top_n:
            break
    return picked


# ------------------------------------------------------------- connectivity
def proxy_entry(name: str, n: dict, dialer: str | None = None) -> list[str]:
    o = n["ovpn"]
    lines = [
        f"  - name: {json.dumps(name, ensure_ascii=False)}",
        "    type: openvpn",
        f"    server: {n['IP']}",
        f"    port: {o.get('port') or 1194}",
        f"    proto: {o.get('proto') or 'tcp'}",
        "    udp: true",
    ]
    if dialer:
        lines.append(f"    dialer-proxy: {json.dumps(dialer, ensure_ascii=False)}")
    if o.get("cipher"):
        lines.append(f"    cipher: {o['cipher']}")
    if o.get("data-ciphers"):
        ciphers = [c.strip() for c in o["data-ciphers"].split(":") if c.strip()]
        lines.append(f"    data-ciphers: [{', '.join(ciphers)}]")
    if o.get("auth"):
        lines.append(f"    auth: {o['auth']}")
    for tag in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
        if o.get(tag):
            lines.append(f"    {tag}: |")
            lines.append(yaml_block(o[tag], "      "))
    if o.get("key-direction"):
        lines.append(f"    key-direction: \"{o['key-direction']}\"")
    return lines


def verify_with_mihomo(nodes: list[dict], binary: str, limit: int) -> tuple[list[dict], dict]:
    """Really connect through each candidate with Mihomo's OpenVPN outbound.

    A node only passes if the OpenVPN handshake succeeds AND an HTTP request
    through the tunnel returns, and we record the observed exit IP. This is
    what keeps dead volunteer nodes out of the daily list.
    """
    ranked_all = sorted(nodes, key=final_score, reverse=True)
    ranked = ranked_all[:limit]
    udp_all = [n for n in ranked_all if n["ovpn"].get("proto") == "udp"]
    missing_udp = [n for n in udp_all if n not in ranked][:40]
    if missing_udp:
        ranked = ranked[: max(0, limit - len(missing_udp))] + missing_udp
    stats = {"verify_tested": 0, "verify_passed": 0, "verify_failed": 0}
    if not ranked or not binary:
        return [], stats
    names = {id(n): f"V{i:02d}" for i, n in enumerate(ranked, 1)}
    lines = ["mixed-port: 17890", "external-controller: 127.0.0.1:19090",
             "mode: rule", "log-level: warning", "proxies:"]
    for n in ranked:
        lines += proxy_entry(names[id(n)], n)
    lines += ["proxy-groups:", "  - name: EXIT", "    type: select", "    proxies:"]
    lines += [f"      - {names[id(n)]}" for n in ranked]
    lines += ["rules:", "  - MATCH,EXIT"]
    passed: list[dict] = []
    with tempfile.TemporaryDirectory() as td:
        cfg = Path(td) / "config.yaml"
        cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
        proc = subprocess.Popen([binary, "-d", td, "-f", str(cfg)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            ready = False
            for _ in range(40):
                time.sleep(0.5)
                try:
                    urllib.request.urlopen("http://127.0.0.1:19090/version", timeout=2)
                    ready = True
                    break
                except Exception:
                    continue
            if not ready:
                print("Mihomo 验证进程未就绪，跳过连通性实测", file=sys.stderr)
                return [], stats
            opener = urllib.request.build_opener(urllib.request.ProxyHandler(
                {"http": "http://127.0.0.1:17890", "https": "http://127.0.0.1:17890"}))

            def delay_of(n):
                q = urllib.parse.urlencode(
                    {"url": "http://cp.cloudflare.com/generate_204", "timeout": 15000})
                try:
                    url = f"http://127.0.0.1:19090/proxies/{names[id(n)]}/delay?{q}"
                    with urllib.request.urlopen(url, timeout=25) as r:
                        return json.loads(r.read()).get("delay")
                except Exception:
                    return None

            # Delay tests run in parallel so we can verify ~50+ nodes per run.
            with ThreadPoolExecutor(max_workers=20) as pool:
                delays = list(pool.map(delay_of, ranked))
            retry_idx = [i for i, d in enumerate(delays) if not isinstance(d, int)]
            if retry_idx:
                print(f"首轮实测失败 {len(retry_idx)} 台，逐台重试一次")
                with ThreadPoolExecutor(max_workers=10) as pool:
                    retried = list(pool.map(delay_of, [ranked[i] for i in retry_idx]))
                for i, d in zip(retry_idx, retried):
                    if isinstance(d, int):
                        delays[i] = d
            for n, delay in zip(ranked, delays):
                stats["verify_tested"] += 1
                name = names[id(n)]
                if not isinstance(delay, int):
                    stats["verify_failed"] += 1
                    print(f"实测失败 {n.get('HostName')} {n['IP']} 握手/请求未通")
                    continue
                exit_ip = ""
                try:
                    req = urllib.request.Request(
                        "http://127.0.0.1:19090/proxies/EXIT",
                        data=json.dumps({"name": name}).encode(), method="PUT",
                        headers={"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=5).read()
                    trace = opener.open("http://1.1.1.1/cdn-cgi/trace", timeout=15).read().decode()
                    exit_ip = next((l[3:] for l in trace.splitlines()
                                    if l.startswith("ip=")), "")
                except Exception:
                    exit_ip = ""
                if not exit_ip:
                    stats["verify_failed"] += 1
                    print(f"实测失败 {n.get('HostName')} {n['IP']} 出口IP未确认")
                    continue
                # Second delay test on the warm tunnel: the first one
                # includes the OpenVPN handshake and reads ~1000ms even
                # for nearby nodes; this is the real round-trip.
                warm = delay_of(n)
                if isinstance(warm, int):
                    delay = min(delay, warm)
                n["delay_ms"] = delay
                n["exit_ip"] = exit_ip
                n["verified"] = True
                stats["verify_passed"] += 1
                passed.append(n)
                print(f"实测通过 {n.get('HostName')} {n['IP']} delay={delay}ms exit={exit_ip}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
    return passed, stats



def verify_udp_singbox(nodes: list[dict], binary: str, limit: int = 40) -> list[dict]:
    """Verify UDP OpenVPN exits with sing-box (Mihomo's OpenVPN UDP
    outbound fails handshakes that real clients complete)."""
    udp = [n for n in nodes if n["ovpn"].get("proto") == "udp"][:limit]
    if not udp or not binary:
        return []
    passed: list[dict] = []

    def test(args):
        idx, n = args
        o = n["ovpn"]
        port = 17900 + idx
        cfg = {
            "log": {"level": "debug"},
            "inbounds": [{"type": "socks", "tag": "in",
                          "listen": "127.0.0.1", "listen_port": port}],
            "endpoints": [{
                "type": "openvpn-client", "tag": "ovpn", "mode": "tls",
                "server": n["IP"], "server_port": o.get("port") or 1194,
                "network": "udp",
                "data_ciphers": [c.strip() for c in
                                 (o.get("data-ciphers") or "AES-128-CBC").split(":")
                                 if c.strip()],
                "data_ciphers_fallback": o.get("cipher") or "AES-128-CBC",
                "auth": o.get("auth") or "SHA1",
                "tls": {"certificate": o.get("ca") or "",
                        "client_certificate": o.get("cert") or "",
                        "client_key": o.get("key") or "",
                        "certificate_profile": "insecure",
                        "version_min": "1.0",
                        "remote_certificate_tls": "none"},
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "ovpn"},
        }
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            log_path = Path(td) / "sing-box.log"
            log_file = open(log_path, "w", encoding="utf-8")
            proc = subprocess.Popen([binary, "run", "-c", str(cfg_path)],
                                    stdout=log_file, stderr=log_file)
            try:
                # sing-box rejects SOCKS connections with "endpoint is not
                # ready yet" until the OpenVPN handshake finishes, and curl
                # fails instantly instead of waiting. Retry until the
                # tunnel is up (or the deadline passes) instead of giving
                # each node a single shot at t=0.
                exit_ip = ""
                deadline = time.time() + 40
                while time.time() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        out = subprocess.run(
                            ["curl", "-s", "--max-time", "8",
                             "--socks5-hostname", f"127.0.0.1:{port}",
                             "http://1.1.1.1/cdn-cgi/trace"],
                            capture_output=True, text=True, timeout=15)
                        exit_ip = next(
                            (l[3:] for l in (out.stdout or "").splitlines()
                             if l.startswith("ip=")), "")
                    except Exception:
                        exit_ip = ""
                    if exit_ip:
                        break
                    time.sleep(2)
                if exit_ip:
                    # warm second request for a realistic delay
                    start = time.time()
                    subprocess.run(
                        ["curl", "-s", "--max-time", "15",
                         "--socks5-hostname", f"127.0.0.1:{port}",
                         "http://cp.cloudflare.com/generate_204"],
                        capture_output=True, timeout=20)
                    n["delay_ms"] = int((time.time() - start) * 1000)
                    n["exit_ip"] = exit_ip
                    n["verified"] = True
                    print(f"UDP实测通过 {n.get('HostName')} {n['IP']} "
                          f"delay={n['delay_ms']}ms exit={exit_ip}")
                    return n
                log_file.flush()
                tail = ""
                try:
                    lines = [l.strip() for l in
                             log_path.read_text(encoding="utf-8",
                                                errors="ignore").splitlines()
                             if "session with" in l or "FATAL" in l]
                    if lines:
                        tail = " | " + lines[-1][-160:]
                except Exception:
                    pass
                print(f"UDP实测失败 {n.get('HostName')} {n['IP']}{tail}")
                return None
            except Exception as e:
                print(f"UDP实测失败 {n.get('HostName')} {n['IP']}: {e}")
                return None
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
                log_file.close()

    with ThreadPoolExecutor(max_workers=10) as pool:
        for n in pool.map(test, enumerate(udp)):
            if n:
                passed.append(n)
    return passed


# ------------------------------------------------------------------ output
def flag(country: str) -> str:
    c = (country or "").upper()
    if len(c) != 2 or not c.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in c)


def node_name(idx: int, n: dict) -> str:
    proto = (n["ovpn"].get("proto") or "tcp").upper()
    return (f"🏠 {flag(n.get('CountryShort'))} "
            f"{(n.get('CountryShort') or '??').upper()}-{idx:02d} [{proto}] "
            f"{n.get('HostName','')}")


def yaml_block(text: str, indent: str) -> str:
    return "\n".join(indent + line for line in text.strip().splitlines())


ENTRY_GROUP = "🚀 入口节点"
EXIT_GROUP = "🏠 家宽出口"


def mihomo_yaml(picked: list[dict]) -> str:
    """Ready-to-merge snippet: dialer-proxy already active, groups included."""
    lines = [
        "# Mihomo / Clash Meta 链式代理片段（已改好，可直接并入现有配置）：",
        "# 1) proxies 段并入你配置的 proxies；proxy-groups 段并入 proxy-groups。",
        f"# 2) 你的入口组如果不叫「{ENTRY_GROUP}」，把下面 dialer-proxy 的值",
        "#    统一替换成你的入口节点/组名（必须一字不差）。",
        "# 3) 规则里把流量指向「🏠 家宽出口」，或在客户端手动选它。",
        "proxies:",
    ]
    for i, n in enumerate(picked, 1):
        lines += proxy_entry(node_name(i, n), n, dialer=ENTRY_GROUP)
    lines += ["", "proxy-groups:",
              f"  - name: {json.dumps(EXIT_GROUP, ensure_ascii=False)}",
              "    type: select",
              "    proxies:"]
    lines += [f"      - {json.dumps(node_name(i, n), ensure_ascii=False)}"
              for i, n in enumerate(picked, 1)]
    return "\n".join(lines) + "\n"


def clash_meta_config(picked: list[dict]) -> str:
    """Complete standalone Clash Meta config; only the entry subscription
    URL needs filling in once."""
    lines = [
        "# Clash Meta 完整配置：只需把下面订阅链接换成你的入口订阅，",
        "# 保存后在 Clash Meta 里导入本文件即可。入口选近的节点，",
        "# 出口在「🏠 家宽出口」里选家宽节点。",
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "proxy-providers:",
        "  入口订阅:",
        "    type: http",
        "    url: \"https://example.com/把这里换成你的订阅链接\"",
        "    path: ./providers/entry.yaml",
        "    interval: 86400",
        "    health-check:",
        "      enable: true",
        "      url: http://cp.cloudflare.com/generate_204",
        "      interval: 300",
        "proxies:",
    ]
    for i, n in enumerate(picked, 1):
        lines += proxy_entry(node_name(i, n), n, dialer=ENTRY_GROUP)
    lines += [
        "proxy-groups:",
        f"  - name: {json.dumps(ENTRY_GROUP, ensure_ascii=False)}",
        "    type: select",
        "    use:",
        "      - 入口订阅",
        "    proxies:",
        "      - DIRECT",
        f"  - name: {json.dumps(EXIT_GROUP, ensure_ascii=False)}",
        "    type: select",
        "    proxies:",
    ]
    lines += [f"      - {json.dumps(node_name(i, n), ensure_ascii=False)}"
              for i, n in enumerate(picked, 1)]
    lines += [
        "  - name: 🚀 节点选择",
        "    type: select",
        "    proxies:",
        f"      - {json.dumps(EXIT_GROUP, ensure_ascii=False)}",
        f"      - {json.dumps(ENTRY_GROUP, ensure_ascii=False)}",
        "      - DIRECT",
        "rules:",
        "  - MATCH,🚀 节点选择",
    ]
    return "\n".join(lines) + "\n"


def usque_combined_ovpn(picked: list[dict]) -> str:
    """One .ovpn listing every picked server as a remote, for clients like
    Usque that try each server in order until one connects. All VPN Gate
    nodes share the same CA/cert/key, so a single profile works."""
    if not picked:
        return ""
    raw = picked[0]["ovpn"].get("raw", "")
    remotes = []
    for n in picked:
        o = n["ovpn"]
        remotes.append(f"remote {n['IP']} {o.get('port') or 1194} {o.get('proto') or 'tcp'}")
    out, inserted = [], False
    for line in raw.splitlines():
        if re.match(r"\s*remote\s+", line):
            if not inserted:
                out += remotes
                out.append("connect-retry-max 1")
                out.append("resolv-retry 5")
                inserted = True
            continue
        out.append(line)
    if not inserted:
        out = remotes + out
    return "\n".join(out) + "\n"


def chain_nodes_payload(picked: list[dict], when: str, stats: dict | None = None) -> dict:
    nodes = []
    for i, n in enumerate(picked, 1):
        o = n["ovpn"]
        nodes.append({
            "name": node_name(i, n), "ip": n["IP"],
            "country": (n.get("CountryShort") or "").upper(),
            "isp": (n.get("ipapi") or {}).get("isp") or "",
            "grade": n["verdict"]["grade"],
            "delay_ms": n.get("delay_ms"), "exit_ip": n.get("exit_ip") or "",
            "port": o.get("port") or 1194, "proto": o.get("proto") or "tcp",
            "cipher": o.get("cipher") or "",
            "data_ciphers": [c.strip() for c in (o.get("data-ciphers") or "").split(":") if c.strip()],
            "auth": o.get("auth") or "",
            "ca": o.get("ca") or "", "cert": o.get("cert") or "", "key": o.get("key") or "",
            "tls-auth": o.get("tls-auth") or "", "tls-crypt": o.get("tls-crypt") or "",
            "tls-crypt-v2": o.get("tls-crypt-v2") or "",
            "key_direction": o.get("key-direction") or "",
            "verified": bool(n.get("verified")),
            "speed_mbps": round((n.get("Speed") or 0) / 1e6),
            "sessions": int(n.get("NumVpnSessions") or 0),
            "confidence": n["verdict"].get("confidence"),
            # Purity estimate: residential confidence minus shared-use
            # signals (proxy flag, many concurrent sessions).
            "purity": max(5, min(98, int(
                (n["verdict"].get("confidence") or 50)
                - (25 if (n.get("ipapi") or {}).get("proxy") else 0)
                - min(int(n.get("NumVpnSessions") or 0), 200) / 10))),
        })
    return {"generated_at": when, "nodes": nodes, "stats": stats or {}}


def html_generator(picked: list[dict], when: str) -> str:
    """Self-contained page: paste an entry node, get a Clash Meta chain
    config with today's residential exits. Entry secrets never leave the
    phone browser."""
    template = (Path(__file__).parent / "chain_generator.html").read_text(encoding="utf-8")
    data = json.dumps(chain_nodes_payload(picked, when), ensure_ascii=False)
    return template.replace("__NODES_JSON__", data)



POOL_FIELDS = ("HostName", "IP", "CountryShort", "CountryLong", "Ping", "Speed",
               "NumVpnSessions", "Score", "Uptime", "Operator",
               "OpenVPN_ConfigData_Base64")


def load_pool() -> list[dict]:
    """Historical endpoint pool accumulated across runs, kept as pool.json
    in this repo and committed back by GitHub Actions after each run.

    VPN Gate's live list is only ~100 volunteers, mostly JP/KR. Remembering
    every endpoint ever seen grows the pool to thousands across many more
    countries; dead ones simply fail the live verification and drop out.
    """
    path = Path(os.environ.get("POOL_FILE", "pool.json"))
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception as e:
        print(f"历史节点池读取失败（不影响本次）: {e}", file=sys.stderr)
        return []


def save_pool(pool: list[dict]) -> None:
    path = Path(os.environ.get("POOL_FILE", "pool.json"))
    path.write_text(json.dumps(pool, ensure_ascii=False, separators=(",", ":")),
                    encoding="utf-8")
    print(f"历史节点池已保存到 {path}，共 {len(pool)} 台")


def merge_pool(pool: list[dict], rows: list[dict]) -> list[dict]:
    now = int(time.time())
    by_ip = {e["IP"]: e for e in pool if e.get("IP")}
    for r in rows:
        if not r.get("IP") or not r.get("OpenVPN_ConfigData_Base64"):
            continue
        entry = {k: r.get(k) for k in POOL_FIELDS}
        prev = by_ip.get(r["IP"]) or {}
        # Only bump last_seen once a day so pool.json diffs stay small.
        entry["last_seen"] = (now if now - int(prev.get("last_seen") or 0) > 86400
                              else int(prev["last_seen"]))
        by_ip[r["IP"]] = entry
    cutoff = now - env_int("POOL_KEEP_DAYS", 21) * 86400
    kept = [e for e in by_ip.values() if int(e.get("last_seen") or 0) >= cutoff]
    kept.sort(key=lambda e: (int(e.get("last_seen") or 0), e.get("Score") or 0),
              reverse=True)
    return kept[: env_int("POOL_MAX", 2500)]


def pool_extras(pool: list[dict], fresh_ips: set, limit: int) -> list[dict]:
    """Extra candidates from history, round-robin by country so rare
    countries get tested instead of drowning in JP/KR volume."""
    by_country: dict[str, list[dict]] = {}
    for e in pool:
        if e["IP"] in fresh_ips:
            continue
        if (e.get("Speed") or 0) < 3_000_000:
            continue
        op = (e.get("Operator") or "").lower()
        if "academic" in op or "university" in op:
            continue
        if (e.get("HostName") or "").startswith("public-vpn-"):
            continue
        by_country.setdefault((e.get("CountryShort") or "??").upper(), []).append(e)
    for lst in by_country.values():
        lst.sort(key=lambda e: e.get("Score") or 0, reverse=True)
    extras: list[dict] = []
    while len(extras) < limit and by_country:
        for cc in sorted(by_country, key=lambda c: -len(by_country[c])):
            if len(extras) >= limit:
                break
            node = dict(by_country[cc].pop(0))
            if not by_country[cc]:
                del by_country[cc]
            for k in ("Ping", "Speed", "NumVpnSessions", "Score", "Uptime"):
                node[k] = node.get(k) or 0
            node["ovpn"] = parse_ovpn(node.get("OpenVPN_ConfigData_Base64", ""))
            node["from_pool"] = True
            extras.append(node)
    return extras


def upload_chain_data(picked: list[dict], when: str, stats: dict | None = None) -> None:
    """Publish today's nodes to the fixed generator page on the notify
    Worker, so tomorrow the same bookmarked page just shows new nodes."""
    url = os.environ.get("NOTIFY_URL", "").strip()
    key = os.environ.get("NOTIFY_KEY", "").strip()
    if not url or not key or not picked:
        return
    endpoint = url.rsplit("/tg-notify", 1)[0] + "/chain-data"
    req = urllib.request.Request(
        endpoint, method="POST",
        data=json.dumps(chain_nodes_payload(picked, when, stats), ensure_ascii=False).encode(),
        headers={**UA, "Content-Type": "application/json", "X-Notify-Key": key})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            print("固定生成页数据已更新:", r.read().decode()[:120])
    except Exception as e:
        print(f"固定生成页数据更新失败（不影响 Telegram）: {e}", file=sys.stderr)


def public_node(idx: int, n: dict) -> dict:
    api, who = n.get("ipapi") or {}, n.get("ipwho") or {}
    return {
        "rank": idx,
        "name": node_name(idx, n),
        "hostname": n.get("HostName"),
        "ip": n["IP"],
        "country": (n.get("CountryShort") or "").upper(),
        "city": api.get("city") or who.get("city") or "",
        "isp": api.get("isp") or who.get("isp") or "",
        "asn": api.get("as") or who.get("asn") or "",
        "ptr": n.get("ptr") or "",
        "grade": n["verdict"]["grade"],
        "confidence": n["verdict"]["confidence"],
        "reasons": n["verdict"]["reasons"],
        "hosting": api.get("hosting"),
        "mobile": api.get("mobile"),
        "proxy_flag": api.get("proxy"),
        "ping_ms": int(n["Ping"]),
        "speed_mbps": round(n["Speed"] / 1e6, 1),
        "sessions": int(n["NumVpnSessions"]),
        "proto": n["ovpn"].get("proto"),
        "port": n["ovpn"].get("port"),
        "verified": bool(n.get("verified")),
        "delay_ms": n.get("delay_ms"),
        "exit_ip": n.get("exit_ip") or "",
    }


def telegram_text(picked: list[dict], stats: dict, when: str) -> str:
    head = (
        f"🏠 <b>VPN Gate 家宽优选 · {when}</b>\n"
        f"全表 {stats['total']} 台 → 初筛 {stats['prefiltered']} 台 → "
        f"A级 {stats['grade_a']} / B级 {stats['grade_b']}，今日推荐 {len(picked)} 台\n"
        "判定: hosting=false 非机房 + 非移动网 + 运营商/反解家宽特征 + "
        "VPN Gate 与两家IP库国家一致(原生)。\n"
        + (f"连通性实测: 实际连接 {stats.get('verify_tested', 0)} 台，"
           f"通过 {stats.get('verify_passed', 0)} 台、淘汰 {stats.get('verify_failed', 0)} 台，"
           "名单里只留实测能通的。\n" if stats.get("verify_tested") else
           "⚠️ 本次未做连通性实测，个别节点可能连不上，换下一台。\n")
        + "附件: Usque 用 usque/ 里的 .ovpn（或合并版一个文件）；"
          "Clash Meta 用 clash-meta-chain.yaml 完整配置。\n"
    )
    if not picked:
        return head + "\n⚠️ 今天没有通过家宽+原生验证的节点，宁缺毋滥，明天再筛。"
    blocks = [head]
    shown = picked[:15]
    for i, n in enumerate(shown, 1):
        p = public_node(i, n)
        blocks.append(
            f"\n<b>{i}. {html.escape(p['name'])}</b> [{p['grade']}级 · 置信{p['confidence']}]\n"
            f"IP: <code>{p['ip']}</code> {html.escape(p['city'])} · {html.escape(str(p['isp']))}\n"
            f"ASN: {html.escape(str(p['asn']))}\n"
            f"{p['proto']}/{p['port']} · Ping {p['ping_ms']}ms · {p['speed_mbps']}Mbps · "
            f"会话 {p['sessions']} · hosting={p['hosting']} mobile={p['mobile']}"
            + (f"\n✅ 已实测连通 · 延迟 {p['delay_ms']}ms · 出口IP <code>{p['exit_ip']}</code>"
               if p["verified"] else "")
            + (f"\nPTR: <code>{html.escape(p['ptr'])}</code>" if p["ptr"] else "")
        )
    if len(picked) > len(shown):
        blocks.append(f"\n…其余 {len(picked) - len(shown)} 台在生成页和附件里，"
                      "页面上点国家标签可只选某个国家，或选全部。")
    blocks.append("\n用法: 打开你收藏的 cleanip 生成页（带钥匙的链接，每天自动换新节点，前置节点会记住不用重粘），或打开附件里的「生成链式配置.html」，把你的前置节点链接粘贴进输入框（兼容 Clash Meta for Android 的 vless/vmess/trojan/ss/hysteria2/tuic/anytls 等协议，也支持订阅链接和 YAML 片段），点生成就得到整合好家宽落地的 yaml，导入 Clash Meta 即可，前置节点只在本机处理不上传。Usque 用户也可以在「代理 → 链式代理」批量导入 usque/ 里的 .ovpn。节点为志愿者家宽，失效就换下一台。")
    return "\n".join(blocks)


def send_via_notify_worker(text: str, zip_path: Path | None) -> bool:
    """Forward through an existing Cloudflare Worker that already holds the
    Telegram bot secrets, so this repo only needs a shared NOTIFY_KEY."""
    url = os.environ.get("NOTIFY_URL", "").strip()
    key = os.environ.get("NOTIFY_KEY", "").strip()
    if not url or not key:
        return False
    boundary = "----vpngate-daily-boundary"
    body = b""
    for field, value in (("text", text),
                         ("caption", "今日家宽节点(已实测): Usque .ovpn + Clash Meta 完整配置 + nodes.json")):
        body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                 f"name=\"{field}\"\r\n\r\n{value}\r\n").encode()
    if zip_path and zip_path.exists():
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
                 f"filename=\"{zip_path.name}\"\r\nContent-Type: application/zip\r\n\r\n").encode()
        body += zip_path.read_bytes() + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={**UA, "Content-Type": f"multipart/form-data; boundary={boundary}",
                 "X-Notify-Key": key,
                 "X-Notify-Target": os.environ.get("NOTIFY_TARGET", "vpngate")})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            result = json.loads(r.read().decode("utf-8", "ignore") or "{}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "ignore")[:500]
        raise RuntimeError(f"通知转发失败 HTTP {e.code}: {detail}") from e
    if not result.get("success"):
        raise RuntimeError(f"通知转发失败: {result}")
    print("Telegram 发送完成（经通知转发 Worker）。")
    return True


def send_telegram(text: str, zip_path: Path | None) -> None:
    if send_via_notify_worker(text, zip_path):
        return
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat_id:
        print("TG_BOT_TOKEN / TG_CHAT_ID 未设置，跳过 Telegram 发送（请在 GitHub Secrets 里填）。",
              file=sys.stderr)
        return
    base = f"https://api.telegram.org/bot{token}"
    # Telegram message limit 4096 chars; split on node boundaries.
    chunks, cur = [], ""
    for part in text.split("\n\n"):
        if len(cur) + len(part) + 2 > 3900 and cur:
            chunks.append(cur)
            cur = part
        else:
            cur = f"{cur}\n\n{part}" if cur else part
    if cur:
        chunks.append(cur)
    for chunk in chunks:
        http_post_json(f"{base}/sendMessage", {
            "chat_id": chat_id, "text": chunk, "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }, timeout=30)
    if zip_path and zip_path.exists():
        boundary = "----vpngate-daily-boundary"
        body = b""
        for field, value in (("chat_id", chat_id),
                             ("caption", "今日家宽节点(已实测): Usque .ovpn + Clash Meta 完整配置 + nodes.json")):
            body += (f"--{boundary}\r\nContent-Disposition: form-data; "
                     f"name=\"{field}\"\r\n\r\n{value}\r\n").encode()
        body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; "
                 f"filename=\"{zip_path.name}\"\r\nContent-Type: application/zip\r\n\r\n").encode()
        body += zip_path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(
            f"{base}/sendDocument", data=body, method="POST",
            headers={**UA, "Content-Type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=60) as r:
            r.read()
    print("Telegram 发送完成。")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", help="本地 VPN Gate CSV 文件（测试用）")
    ap.add_argument("--out", default="out")
    ap.add_argument("--dry-run", action="store_true", help="不发 Telegram")
    ap.add_argument("--silent", action="store_true",
                    help="只更新固定生成页数据，不发 Telegram（日内刷新用）")
    ap.add_argument("--prefilter-only", action="store_true",
                    help="只做初筛并打印候选，不查 IP 库（离线测试用）")
    ap.add_argument("--mihomo", default=os.environ.get("MIHOMO_BIN", ""),
                    help="Mihomo 二进制路径，用于连通性实测（可选）")
    ap.add_argument("--singbox", default=os.environ.get("SINGBOX_BIN", ""),
                    help="sing-box 二进制路径，用于 UDP 节点实测（可选）")
    args = ap.parse_args()

    rows, source = fetch_servers(args.input)
    cands = prefilter(rows)
    hist_pool = [] if args.input else merge_pool(load_pool(), rows)
    if hist_pool:
        extras = pool_extras(hist_pool, {c["IP"] for c in cands},
                             env_int("POOL_EXTRA", 120))
        countries = len({(e.get("CountryShort") or "??").upper() for e in hist_pool})
        print(f"历史节点池 {len(hist_pool)} 台 / {countries} 国，"
              f"本次额外带入 {len(extras)} 台历史候选")
        cands = cands + extras
    print(f"来源 {source}：全表 {len(rows)} 台，初筛候选 {len(cands)} 台")
    if args.prefilter_only:
        for c in cands:
            print(c.get("HostName"), c["IP"], c.get("CountryShort"),
                  f"ping={int(c['Ping'])}", f"speed={c['Speed']/1e6:.0f}Mbps",
                  f"sessions={int(c['NumVpnSessions'])}", c["ovpn"].get("proto"), c["ovpn"].get("port"))
        return 0

    ipapi = check_ip_api([c["IP"] for c in cands])
    print(f"ip-api 返回 {len(ipapi)}/{len(cands)}")
    for c in cands:
        c["ipapi"] = ipapi.get(c["IP"], {})
        # Second source only where it can change the verdict.
        if c["ipapi"].get("hosting") is False or not c["ipapi"]:
            c["ipwho"] = check_ipwho(c["IP"])
            c["ptr"] = reverse_dns(c["IP"])
            time.sleep(0.3)
        else:
            c["ipwho"], c["ptr"] = {}, ""
        c["verdict"] = classify(c)

    qualified = [c for c in cands if c["verdict"]["grade"] in ("A", "B")]
    verify_stats = {"verify_tested": 0, "verify_passed": 0, "verify_failed": 0}
    pool = qualified
    if args.mihomo:
        verified, verify_stats = verify_with_mihomo(
            qualified, args.mihomo, env_int("VERIFY_LIMIT", 25))
        if args.singbox:
            udp_passed = verify_udp_singbox(qualified, args.singbox)
            have = {id(n) for n in verified}
            verified = verified + [n for n in udp_passed if id(n) not in have]
            verify_stats["verify_passed"] = len(verified)
        if verified:
            pool = verified
        else:
            print("连通性实测无一通过，退回未实测名单", file=sys.stderr)
    print("实测通过协议分布:", dict(Counter(
        n["ovpn"].get("proto") for n in pool if n.get("verified"))))
    picked = select(pool, env_int("TOP_N", 10))
    print("入选协议分布:", dict(Counter(
        n["ovpn"].get("proto") for n in picked)))
    proto_passed = Counter(n["ovpn"].get("proto") for n in pool if n.get("verified"))
    proto_picked = Counter(n["ovpn"].get("proto") for n in picked)
    stats = {
        "total": len(rows), "prefiltered": len(cands),
        "grade_a": sum(1 for c in qualified if c["verdict"]["grade"] == "A"),
        "grade_b": sum(1 for c in qualified if c["verdict"]["grade"] == "B"),
        "rejected": len(cands) - len(qualified),
        **verify_stats,
        "proto_passed": dict(proto_passed), "proto_picked": dict(proto_picked),
        "pool_size": len(hist_pool),
    }
    print(f"合格 A={stats['grade_a']} B={stats['grade_b']}，"
          f"实测通过 {verify_stats['verify_passed']}/{verify_stats['verify_tested']}，"
          f"推荐 {len(picked)} 台")

    out = Path(args.out)
    (out / "ovpn").mkdir(parents=True, exist_ok=True)
    when = datetime.now(ZoneInfo("Asia/Singapore")).strftime("%Y-%m-%d %H:%M SGT")
    nodes = [public_node(i, n) for i, n in enumerate(picked, 1)]
    (out / "nodes.json").write_text(
        json.dumps({"generated_at": when, "stats": stats, "nodes": nodes},
                   ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "mihomo-proxies.yaml").write_text(mihomo_yaml(picked), encoding="utf-8")
    (out / "clash-meta-chain.yaml").write_text(clash_meta_config(picked), encoding="utf-8")
    (out / "生成链式配置.html").write_text(html_generator(picked, when), encoding="utf-8")
    (out / "usque").mkdir(parents=True, exist_ok=True)
    for i, n in enumerate(picked, 1):
        isp = re.sub(r"[^A-Za-z0-9]+", "-", str((n.get("ipapi") or {}).get("isp") or "")).strip("-")[:24]
        tag = "verified" if n.get("verified") else "unverified"
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_",
                      f"{i:02d}-{(n.get('CountryShort') or 'XX')}-{isp}-{n['verdict']['grade']}-{tag}")
        (out / "ovpn" / f"{safe}.ovpn").write_text(n["ovpn"].get("raw", ""), encoding="utf-8")
        (out / "usque" / f"{safe}.ovpn").write_text(n["ovpn"].get("raw", ""), encoding="utf-8")
    if picked:
        (out / "usque" / "00-all-in-one-auto-try.ovpn").write_text(
            usque_combined_ovpn(picked), encoding="utf-8")
    text = telegram_text(picked, stats, when)
    (out / "report.txt").write_text(re.sub(r"<[^>]+>", "", text), encoding="utf-8")
    zip_path = out / f"vpngate-residential-{datetime.now(ZoneInfo('Asia/Singapore')):%Y%m%d}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(out.rglob("*")):
            if f.is_file() and f != zip_path:
                z.write(f, f.relative_to(out))
    print(text)
    if not args.dry_run:
        if not args.silent:
            send_telegram(text, zip_path if picked else None)
        upload_chain_data(picked, when, stats)
        if hist_pool:
            save_pool(hist_pool)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
