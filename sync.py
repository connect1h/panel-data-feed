#!/usr/bin/env python3
"""Three-layer data sync: light (3h) / heavy (12h) / patrol merged into light.

Light: fetch list, classify, update pool + stability, produce candidates.
       Also patrols currently published nodes (TCP reachability of top few);
       if most are unreachable and rate-limit allows, runs heavy inline.
Heavy: real connectivity verification (TCP via core binary, UDP via second
       binary), two delay rounds, fail-closed publish (<5 passed keeps old).
State lives in state/ and is committed back by the workflow.
"""
import argparse
import json
import os
import socket
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core  # noqa: E402

BASE = Path(__file__).resolve().parent
STATE = Path(os.environ.get("STATE_DIR", BASE / "state"))
STATE.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("POOL_FILE", str(STATE / "pool.json"))

COUNTRY_CAPS = {"JP": 16, "KR": 16, "TW": 4, "TH": 4, "VN": 4, "SG": 2}
TOTAL_CAP = int(os.environ.get("TOTAL_CAP", "40"))
MIN_PUBLISH = 5


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(name, default):
    p = STATE / name
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return default


def save_json(name, data):
    p = STATE / name
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(p)


def key_of(n):
    ovpn = n.get("ovpn") or {}
    return f"{n.get('IP')}:{ovpn.get('port')}:{ovpn.get('proto')}"


def stability_bonus(stab, n):
    s = stab.get(key_of(n)) or {}
    return min(s.get("consec_pass", 0), 5) * 2 + min(s.get("qualified_rounds", 0), 10) * 0.5


def classify_rows(rows):
    """ip-api batch + ipwho/PTR for plausible rows, then grade. Returns A/B nodes."""
    api = core.check_ip_api([r["IP"] for r in rows])
    out = []
    for r in rows:
        r["ipapi"] = api.get(r["IP"]) or {}
        if r["ipapi"].get("hosting") is False or not r["ipapi"]:
            r["ipwho"] = core.check_ipwho(r["IP"])
            r["ptr"] = core.reverse_dns(r["IP"])
            time.sleep(0.3)
        else:
            r["ipwho"], r["ptr"] = {}, ""
        r["verdict"] = core.classify(r)
        if r["verdict"]["grade"] in ("A", "B"):
            out.append(r)
    return out


def cap_candidates(nodes, stab):
    ranked = sorted(nodes, key=lambda n: core.final_score(n) + stability_bonus(stab, n),
                    reverse=True)
    picked, per_country, seen_ip = [], Counter(), set()
    for n in ranked:
        cc = (n.get("CountryShort") or "?").upper()
        if per_country[cc] >= COUNTRY_CAPS.get(cc, 2) or n["IP"] in seen_ip:
            continue
        picked.append(n)
        per_country[cc] += 1
        seen_ip.add(n["IP"])
        if len(picked) >= TOTAL_CAP:
            break
    return picked


def run_light():
    os.environ.setdefault("MIN_SPEED_MBPS", "5")
    os.environ.setdefault("MAX_PING_MS", "500")
    os.environ.setdefault("MAX_SESSIONS", "400")
    rows, source = core.fetch_servers(None)
    print(f"[light] fetched {len(rows)} rows from {source}")
    pool = core.merge_pool(core.load_pool(), rows)
    core.save_pool(pool)
    print(f"[light] pool size {len(pool)}")

    # Per-country prefilter so JP volume cannot crowd out KR/thin pools.
    cands, seen = [], set()
    for cc in COUNTRY_CAPS:
        os.environ["COUNTRIES"] = cc
        os.environ["CHECK_LIMIT"] = "80"
        for r in core.prefilter(rows):
            if r["IP"] not in seen:
                seen.add(r["IP"])
                cands.append(r)
    # Historical pool extras for thin countries.
    extras = [r for r in core.pool_extras(pool, seen, 60)
              if (r.get("CountryShort") or "").upper() in COUNTRY_CAPS]
    for r in extras:
        if r["IP"] not in seen:
            seen.add(r["IP"])
            cands.append(r)
    print(f"[light] prefiltered {len(cands)} (incl {len(extras)} from pool)")

    qualified = classify_rows(cands)
    stab = load_json("stability.json", {})
    ts = int(time.time())
    for n in cands:
        s = stab.setdefault(key_of(n), {"first_seen": ts, "seen_rounds": 0,
                                         "qualified_rounds": 0, "verify_pass": 0,
                                         "verify_fail": 0, "consec_pass": 0,
                                         "consec_fail": 0})
        s["last_seen"] = ts
        s["seen_rounds"] += 1
    for n in qualified:
        stab[key_of(n)]["qualified_rounds"] += 1
    # Prune stability entries unseen for 21 days.
    stab = {k: v for k, v in stab.items() if ts - v.get("last_seen", ts) < 21 * 86400}
    save_json("stability.json", stab)

    picked = cap_candidates(qualified, stab)
    # Public coarse pass publishes two files: the latest candidate set
    # (candidates.json, the only file the private fine pass reads) and the
    # accumulated residential pool (residential_pool.json, history record).
    save_json("candidates.json", {"generated_at": now_iso(), "nodes": picked})
    rpool = load_json("residential_pool.json", {})
    entries = rpool.get("nodes") or {}
    for n in qualified:
        e = dict(n)
        e["last_seen"] = ts
        entries[key_of(n)] = e
    entries = {k: v for k, v in entries.items()
               if ts - v.get("last_seen", ts) < 21 * 86400}
    save_json("residential_pool.json",
              {"generated_at": now_iso(), "count": len(entries), "nodes": entries})
    print(f"[light] residential pool size {len(entries)}")
    dist = Counter((n.get("CountryShort") or "?").upper() for n in picked)
    grades = Counter(n["verdict"]["grade"] for n in picked)
    print(f"[light] qualified {len(qualified)}, candidates {len(picked)} "
          f"countries={dict(dist)} grades={dict(grades)}")
    return picked


def patrol():
    """Check top published nodes' TCP reachability; True if most are dead."""
    published = load_json("published.json", {})
    nodes = (published.get("nodes") or [])[:6]
    if len(nodes) < 3:
        print("[patrol] no published set yet, skip")
        return False
    alive = 0
    for n in nodes:
        ovpn = n.get("ovpn") or {}
        if ovpn.get("proto") != "tcp":
            alive += 1  # UDP reachability not probed here; don't count as dead
            continue
        try:
            with socket.create_connection((n["IP"], int(ovpn.get("port") or 0)), timeout=6):
                alive += 1
        except Exception:
            pass
    print(f"[patrol] published top {len(nodes)}: reachable {alive}")
    state = load_json("patrol_state.json", {})
    state["last_patrol_at"] = int(time.time())
    state["last_patrol_alive"] = alive
    state["last_patrol_total"] = len(nodes)
    save_json("patrol_state.json", state)
    if alive * 2 >= len(nodes):
        return False
    # Majority dead: trigger heavy at most once per 6h, and not right after one.
    now = int(time.time())
    if now - state.get("last_trigger_at", 0) < 6 * 3600:
        print("[patrol] majority dead but trigger rate-limited")
        return False
    if now - state.get("last_heavy_at", 0) < 3600:
        print("[patrol] majority dead but heavy ran recently")
        return False
    state["last_trigger_at"] = now
    save_json("patrol_state.json", state)
    print("[patrol] majority dead, triggering heavy")
    return True


def publish(nodes, stats):
    """POST chain-data and verify response. Returns True on confirmed success."""
    url = os.environ.get("NOTIFY_URL", "")
    key = os.environ.get("NOTIFY_KEY", "")
    if not url or not key:
        print("[publish] NOTIFY_URL/NOTIFY_KEY missing, cannot publish")
        return False
    endpoint = url.rsplit("/tg-notify", 1)[0] + "/chain-data"
    payload = core.chain_nodes_payload(nodes, now_iso(), stats)
    import urllib.request
    req = urllib.request.Request(
        endpoint, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "X-Notify-Key": key,
                 **core.UA}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "ignore")
            print(f"[publish] HTTP {resp.status} body={body[:200]}")
            return resp.status == 200 and '"success":true' in body.replace(" ", "")
    except Exception as e:
        print(f"[publish] failed: {e!r}")
        return False


def run_heavy():
    # Two-stage layout: coarse pass runs in a public repo and publishes
    # candidates.json; this fine pass (private repo) pulls it from there.
    cand_url = os.environ.get("CANDIDATES_URL", "").strip()
    if cand_url:
        try:
            import urllib.request
            req = urllib.request.Request(cand_url, headers={"User-Agent": "data-sync"})
            with urllib.request.urlopen(req, timeout=60) as r:
                cand = json.loads(r.read().decode("utf-8"))
            save_json("candidates.json", cand)
            print(f"[heavy] pulled candidates from feed: {len(cand.get('nodes') or [])}")
        except Exception as e:
            print(f"[heavy] feed pull failed ({e!r}), falling back to local candidates")
            cand = load_json("candidates.json", {})
    else:
        cand = load_json("candidates.json", {})
    nodes = cand.get("nodes") or []
    age_ok = False
    if cand.get("generated_at"):
        try:
            gen = datetime.strptime(cand["generated_at"], "%Y-%m-%dT%H:%M:%SZ")
            age_ok = (datetime.now(timezone.utc).replace(tzinfo=None) - gen).total_seconds() < 7 * 3600
        except Exception:
            pass
    if not nodes or not age_ok:
        print("[heavy] candidates missing/stale, running light first")
        nodes = run_light()
    print(f"[heavy] verifying {len(nodes)} candidates")

    mihomo = os.environ.get("MIHOMO_BIN", "./mihomo")
    singbox = os.environ.get("SINGBOX_BIN", "./sing-box")
    tcp = [n for n in nodes if (n.get("ovpn") or {}).get("proto") == "tcp"]
    udp_all = [n for n in nodes if (n.get("ovpn") or {}).get("proto") == "udp"]
    # Second binary's config cannot carry static keys; skip those honestly.
    udp = [n for n in udp_all
           if not (n["ovpn"].get("tls-auth") or n["ovpn"].get("tls-crypt")
                   or n["ovpn"].get("tls-crypt-v2"))]
    print(f"[heavy] tcp={len(tcp)} udp={len(udp)} (udp skipped static-key: {len(udp_all)-len(udp)})")

    passed, stats = [], {}
    if tcp:
        p, stats = core.verify_with_mihomo(tcp, mihomo, len(tcp))
        passed += p
        print(f"[heavy] tcp round1 passed {len(p)}/{len(tcp)} stats={stats}")
    if udp:
        p = core.verify_udp_singbox(udp, singbox, len(udp))
        passed += p
        print(f"[heavy] udp passed {len(p)}/{len(udp)}")

    # Second delay round for TCP passers; keep better (min) delay.
    tcp_passed = [n for n in passed if (n.get("ovpn") or {}).get("proto") == "tcp"]
    if tcp_passed:
        for n in tcp_passed:
            n["delay_rounds"] = [n.get("delay_ms")]
        p2, _ = core.verify_with_mihomo(tcp_passed, mihomo, len(tcp_passed))
        by_key = {key_of(n): n for n in p2}
        for n in tcp_passed:
            if key_of(n) in by_key and by_key[key_of(n)].get("delay_ms"):
                n["delay_rounds"].append(by_key[key_of(n)]["delay_ms"])
                n["delay_ms"] = min(d for d in n["delay_rounds"] if d)
        print(f"[heavy] tcp round2 passed {len(p2)}/{len(tcp_passed)}")

    stab = load_json("stability.json", {})
    passed_keys = {key_of(n) for n in passed}
    for n in nodes:
        s = stab.setdefault(key_of(n), {"first_seen": int(time.time()),
                                         "seen_rounds": 0, "qualified_rounds": 0,
                                         "verify_pass": 0, "verify_fail": 0,
                                         "consec_pass": 0, "consec_fail": 0})
        if key_of(n) in passed_keys:
            s["verify_pass"] += 1
            s["consec_pass"] += 1
            s["consec_fail"] = 0
        else:
            s["verify_fail"] += 1
            s["consec_fail"] += 1
            s["consec_pass"] = 0
    for n in passed:
        if n.get("delay_ms"):
            stab[key_of(n)]["last_delay_ms"] = n["delay_ms"]
    save_json("stability.json", stab)

    passed = cap_candidates(passed, stab)
    dist = Counter((n.get("CountryShort") or "?").upper() for n in passed)
    protos = Counter((n.get("ovpn") or {}).get("proto") for n in passed)
    delays = sorted(n["delay_ms"] for n in passed if n.get("delay_ms"))
    print(f"[heavy] final passed {len(passed)} countries={dict(dist)} "
          f"protos={dict(protos)} delay_ms min/med/max="
          f"{delays[0] if delays else '-'}/{delays[len(delays)//2] if delays else '-'}/"
          f"{delays[-1] if delays else '-'}")

    state = load_json("patrol_state.json", {})
    state["last_heavy_at"] = int(time.time())
    save_json("patrol_state.json", state)

    if len(passed) < MIN_PUBLISH:
        print(f"[heavy] FAIL-CLOSED: {len(passed)} < {MIN_PUBLISH}, keeping old published data")
        return 2
    stats_out = {"candidates": len(nodes), "passed": len(passed),
                 "countries": dict(dist), "protos": dict(protos)}
    if not publish(passed, stats_out):
        print("[heavy] publish not confirmed, keeping old published.json")
        return 3
    # Strip certificate material before persisting; patrol only needs ip/port/proto.
    slim = []
    for n in passed:
        m = {k: n.get(k) for k in ("IP", "CountryShort", "delay_ms", "exit_ip")}
        m["ovpn"] = {k: (n.get("ovpn") or {}).get(k) for k in ("proto", "port")}
        slim.append(m)
    save_json("published.json", {"generated_at": now_iso(), "nodes": slim,
                                 "stats": stats_out})
    print("[heavy] published OK")

    # Daily summary via notify worker to the existing Telegram bot.
    if os.environ.get("NOTIFY_URL"):
        try:
            text = (f"家宽优选日报：实测通过 {len(passed)} 台 {dict(dist)}，"
                    f"延迟 {delays[0] if delays else '-'}~{delays[-1] if delays else '-'}ms，"
                    f"UDP 通过 {protos.get('udp', 0)} 台。cleanip 页面已更新。")
            core.send_via_notify_worker(text, None)
            print("[heavy] daily summary sent")
        except Exception as e:
            print(f"[heavy] summary send failed: {e!r}")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["light", "heavy"])
    args = ap.parse_args()
    if args.mode == "light":
        run_light()
        # Patrol only where published state exists (private side); the
        # public coarse pass must never trigger verification inline.
        if os.environ.get("PATROL") == "1" and patrol():
            return run_heavy()
        return 0
    return run_heavy()


if __name__ == "__main__":
    sys.exit(main())
