#!/usr/bin/env python3
"""free-nodes builder: fetch -> parse -> dedupe -> probe -> geo -> bucket.

Outputs:
  subs/<bucket>.yaml|.txt   (all / big region / sub region / country)
  index.json, nodes.json
"""
import argparse
import base64
import json
import re
import socket
import statistics
import time
import urllib.parse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36"

SOURCES = [
    {"name": "free18/v2ray", "url": "https://raw.githubusercontent.com/free18/v2ray/main/v.txt", "fmt": "base64"},
    {"name": "ermaozi/get_subscribe", "url": "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt", "fmt": "base64"},
    {"name": "Pawdroid/Free-servers", "url": "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub", "fmt": "base64"},
    {"name": "aiboboxx/v2rayfree", "url": "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/sub", "fmt": "base64"},
    {"name": "zhuhaiuk/free-nodes", "url": "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml", "fmt": "clash"},
]

# ISO country -> (big region, sub region)
REGION_MAP = {
    # Asia
    "CN": ("asia", "asia-east"), "HK": ("asia", "asia-east"), "TW": ("asia", "asia-east"),
    "JP": ("asia", "asia-east"), "KR": ("asia", "asia-east"), "MN": ("asia", "asia-east"), "MO": ("asia", "asia-east"),
    "SG": ("asia", "asia-se"), "MY": ("asia", "asia-se"), "TH": ("asia", "asia-se"), "VN": ("asia", "asia-se"),
    "PH": ("asia", "asia-se"), "ID": ("asia", "asia-se"), "KH": ("asia", "asia-se"), "LA": ("asia", "asia-se"),
    "MM": ("asia", "asia-se"), "BN": ("asia", "asia-se"),
    "IN": ("asia", "asia-south"), "PK": ("asia", "asia-south"), "BD": ("asia", "asia-south"),
    "LK": ("asia", "asia-south"), "NP": ("asia", "asia-south"),
    # Middle East
    "AE": ("middle-east", "middle-east"), "SA": ("middle-east", "middle-east"), "TR": ("middle-east", "middle-east"),
    "IL": ("middle-east", "middle-east"), "IR": ("middle-east", "middle-east"), "QA": ("middle-east", "middle-east"),
    "KW": ("middle-east", "middle-east"), "OM": ("middle-east", "middle-east"), "BH": ("middle-east", "middle-east"),
    "JO": ("middle-east", "middle-east"), "LB": ("middle-east", "middle-east"),
    # Europe
    "GB": ("europe", "europe"), "DE": ("europe", "europe"), "FR": ("europe", "europe"), "NL": ("europe", "europe"),
    "IT": ("europe", "europe"), "ES": ("europe", "europe"), "PT": ("europe", "europe"), "CH": ("europe", "europe"),
    "AT": ("europe", "europe"), "SE": ("europe", "europe"), "NO": ("europe", "europe"), "DK": ("europe", "europe"),
    "FI": ("europe", "europe"), "PL": ("europe", "europe"), "CZ": ("europe", "europe"), "GR": ("europe", "europe"),
    "RU": ("europe", "europe"), "UA": ("europe", "europe"), "IE": ("europe", "europe"), "BE": ("europe", "europe"),
    "HU": ("europe", "europe"), "RO": ("europe", "europe"), "RS": ("europe", "europe"), "BG": ("europe", "europe"),
    "HR": ("europe", "europe"), "SK": ("europe", "europe"), "SI": ("europe", "europe"), "LT": ("europe", "europe"),
    "LV": ("europe", "europe"), "EE": ("europe", "europe"), "IS": ("europe", "europe"), "LU": ("europe", "europe"),
    "MT": ("europe", "europe"),
    # Americas
    "US": ("americas", "americas-north"), "CA": ("americas", "americas-north"), "MX": ("americas", "americas-north"),
    "BR": ("americas", "americas-south"), "AR": ("americas", "americas-south"), "CL": ("americas", "americas-south"),
    "CO": ("americas", "americas-south"), "PE": ("americas", "americas-south"), "VE": ("americas", "americas-south"),
    "EC": ("americas", "americas-south"), "UY": ("americas", "americas-south"), "PY": ("americas", "americas-south"),
    "BO": ("americas", "americas-south"), "CR": ("americas", "americas-north"), "PA": ("americas", "americas-north"),
    # Africa
    "ZA": ("africa", "africa"), "EG": ("africa", "africa"), "NG": ("africa", "africa"), "KE": ("africa", "africa"),
    "MA": ("africa", "africa"), "DZ": ("africa", "africa"), "TN": ("africa", "africa"), "GH": ("africa", "africa"),
    "ET": ("africa", "africa"), "TZ": ("africa", "africa"), "UG": ("africa", "africa"),
    # Oceania
    "AU": ("oceania", "oceania"), "NZ": ("oceania", "oceania"), "FJ": ("oceania", "oceania"), "PG": ("oceania", "oceania"),
}

REGION_NAMES = {
    "asia": "亚洲", "europe": "欧洲", "americas": "美洲", "middle-east": "中东",
    "africa": "非洲", "oceania": "大洋洲",
    "asia-east": "东亚", "asia-se": "东南亚", "asia-south": "南亚",
    "americas-north": "北美", "americas-south": "南美",
}


def b64d(s: str) -> bytes:
    s = s.strip().replace("\n", "").replace("\r", "")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def parse_uri(uri: str):
    """Parse ss/vmess/vless/trojan/hysteria2 URI -> canonical node dict."""
    uri = uri.strip()
    if uri.startswith("ss://"):
        body = uri[5:]
        name = ""
        if "#" in body:
            body, name = body.split("#", 1)
            name = urllib.parse.unquote(name)
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                try:
                    userinfo = b64d(userinfo).decode()
                except Exception:
                    return None
            method, _, password = userinfo.partition(":")
        else:
            try:
                dec = b64d(body.split("?")[0]).decode()
            except Exception:
                return None
            method, _, rest = dec.partition(":")
            hostport, _, password = rest.rpartition(":")
            # rest = host:port? not reliable; skip this rare form
            return None
        hostport = hostport.split("?")[0].split("/")[0]
        if ":" not in hostport:
            return None
        host, port = hostport.rsplit(":", 1)
        return {"type": "ss", "name": name, "server": host, "port": int(port),
                "cipher": method, "password": password}

    if uri.startswith("vmess://"):
        try:
            raw = b64d(uri[8:].split("#")[0]).decode()
            d = json.loads(raw)
        except Exception:
            return None
        return {"type": "vmess", "name": d.get("ps") or "", "server": d.get("add"), "port": int(d.get("port") or 0),
                "uuid": d.get("id"), "alterId": int(d.get("aid") or 0), "cipher": d.get("scy") or "auto",
                "network": d.get("net") or "tcp", "path": d.get("path") or "", "host": d.get("host") or "",
                "tls": str(d.get("tls") or "").lower() in ("tls", "true", "1"), "sni": d.get("sni") or ""}

    if uri.startswith(("vless://", "trojan://", "hysteria2://", "hy2://")):
        scheme = uri.split("://", 1)[0]
        rest = uri.split("://", 1)[1]
        name = ""
        if "#" in rest:
            rest, name = rest.split("#", 1)
            name = urllib.parse.unquote(name)
        q = {}
        if "?" in rest:
            rest, qs = rest.split("?", 1)
            q = dict(urllib.parse.parse_qsl(qs))
        if "@" not in rest:
            return None
        auth, hostport = rest.rsplit("@", 1)
        if ":" not in hostport:
            return None
        host, port = hostport.rsplit(":", 1)
        if not port.isdigit():
            return None
        typ = {"hy2": "hysteria2"}.get(scheme, scheme)
        node = {"type": typ, "name": name, "server": host, "port": int(port),
                "sni": q.get("sni") or q.get("peer") or "", "network": q.get("type") or "tcp",
                "path": q.get("path") or "", "host": q.get("host") or "",
                "tls": q.get("security") in ("tls", "reality") or typ in ("trojan", "hysteria2"),
                "security": q.get("security") or "", "flow": q.get("flow") or "",
                "pbk": q.get("pbk") or "", "sid": q.get("sid") or ""}
        if typ == "trojan":
            node["password"] = auth
        else:
            node["uuid"] = auth
        return node
    return None


def parse_clash(text: str):
    try:
        d = yaml.safe_load(text) or {}
    except Exception:
        return []
    out = []
    for p in d.get("proxies") or []:
        if not isinstance(p, dict):
            continue
        t = p.get("type")
        n = {"type": t, "name": p.get("name") or "", "server": p.get("server") or "",
             "port": int(p.get("port") or 0)}
        if not n["server"] or not n["port"]:
            continue
        for k in ("cipher", "password", "uuid", "alterId", "network", "tls", "sni", "servername",
                  "flow", "skip-cert-verify"):
            if k in p:
                n[k] = p[k]
        if isinstance(p.get("ws-opts"), dict):
            n["path"] = p["ws-opts"].get("path") or ""
            n["host"] = (p["ws-opts"].get("headers") or {}).get("Host") or ""
        if isinstance(p.get("reality-opts"), dict):
            n["security"] = "reality"
            n["pbk"] = p["reality-opts"].get("public-key") or ""
            n["sid"] = p["reality-opts"].get("short-id") or ""
        out.append(n)
    return out


def fetch_source(src):
    try:
        r = requests.get(src["url"], headers={"User-Agent": UA}, timeout=40)
        r.raise_for_status()
        text = r.text
        if src["fmt"] == "clash":
            nodes = parse_clash(text)
        else:
            # 有的源会从 base64 切成明文 URI 列表（ermaozi 就切过）；先看有没有 "://" 再决定要不要解码
            if "://" in text:
                dec = text
            else:
                try:
                    dec = b64d(text).decode("utf-8", "replace")
                except Exception:
                    dec = text
            nodes = [n for n in (parse_uri(u) for u in dec.splitlines() if u.strip()) if n]
        if not nodes and not text.strip():
            return {"name": src["name"], "ok": False, "count": 0, "error": "empty body", "nodes": []}
        if not nodes:
            return {"name": src["name"], "ok": False, "count": 0,
                    "error": "parsed 0 nodes; head=" + text[:80].replace("\n", " "), "nodes": []}
        return {"name": src["name"], "ok": bool(nodes), "count": len(nodes), "error": "", "nodes": nodes}
    except Exception as e:  # noqa: BLE001
        return {"name": src["name"], "ok": False, "count": 0, "error": str(e)[:120], "nodes": []}


def node_key(n):
    cred = n.get("uuid") or n.get("password") or ""
    return f'{n["type"]}|{n["server"]}|{n["port"]}|{cred}'


def tcp_probe(n, timeout=2.5):
    t0 = time.time()
    try:
        with socket.create_connection((n["server"], int(n["port"])), timeout=timeout):
            return round((time.time() - t0) * 1000)
    except Exception:
        return None


def geo_lookup(hosts):
    ips = {}
    for h in hosts:
        try:
            ips[h] = socket.gethostbyname(h)
        except Exception:
            ips[h] = None
    uniq = sorted({v for v in ips.values() if v})
    info = {}
    for i in range(0, len(uniq), 100):
        chunk = uniq[i:i + 100]
        try:
            r = requests.post("http://ip-api.com/batch?fields=query,country,countryCode,city,isp",
                              json=[{"query": q} for q in chunk], timeout=30)
            for row in r.json():
                info[row.get("query")] = row
            time.sleep(1.5)
        except Exception:
            continue
    return ips, info


def to_clash(n):
    out = {"name": n["name"] or f'{n["server"]}:{n["port"]}', "type": n["type"], "server": n["server"],
           "port": int(n["port"]), "udp": True}
    if n["type"] == "ss":
        out.update(cipher=n.get("cipher") or "aes-256-gcm", password=n.get("password") or "")
    elif n["type"] == "vmess":
        out.update(uuid=n.get("uuid") or "", alterId=int(n.get("alterId") or 0),
                   cipher=n.get("cipher") or "auto", network=n.get("network") or "tcp",
                   tls=bool(n.get("tls")),
                   servername=n.get("sni") or n.get("host") or "")
    elif n["type"] == "vless":
        out.update(uuid=n.get("uuid") or "", network=n.get("network") or "tcp", tls=bool(n.get("tls")),
                   servername=n.get("sni") or n.get("host") or "")
        if n.get("flow"):
            out["flow"] = n["flow"]
        if n.get("security") == "reality":
            out["reality-opts"] = {"public-key": n.get("pbk") or "", "short-id": n.get("sid") or ""}
    elif n["type"] in ("trojan", "hysteria2"):
        out.update({"password": n.get("password") or "", "sni": n.get("sni") or "",
                    "skip-cert-verify": True})
    if n.get("network") == "ws":
        out["network"] = "ws"
        out["ws-opts"] = {"path": n.get("path") or "/", "headers": {"Host": n.get("host") or n.get("sni") or ""}}
    return out


def to_uri(n):
    name = urllib.parse.quote(n["name"] or "")
    typ = n["type"]
    if typ == "ss":
        user = base64.b64encode(f'{n.get("cipher")}:{n.get("password")}'.encode()).decode().rstrip("=")
        return f'ss://{user}@{n["server"]}:{n["port"]}#{name}'
    if typ == "vmess":
        d = {"v": "2", "ps": n["name"], "add": n["server"], "port": str(n["port"]), "id": n.get("uuid"),
             "aid": str(n.get("alterId") or 0), "scy": n.get("cipher") or "auto",
             "net": n.get("network") or "tcp", "type": "none", "host": n.get("host") or "",
             "path": n.get("path") or "", "tls": "tls" if n.get("tls") else "",
             "sni": n.get("sni") or ""}
        return "vmess://" + base64.b64encode(json.dumps(d, ensure_ascii=False).encode()).decode()
    q = {}
    if n.get("sni"):
        q["sni"] = n["sni"]
    if n.get("network") and n.get("network") != "tcp":
        q["type"] = n["network"]
    if n.get("path"):
        q["path"] = n["path"]
    if n.get("host"):
        q["host"] = n["host"]
    if typ == "vless":
        if n.get("security") == "reality":
            q["security"] = "reality"
            q["pbk"] = n.get("pbk") or ""
            q["sid"] = n.get("sid") or ""
        elif n.get("tls"):
            q["security"] = "tls"
        if n.get("flow"):
            q["flow"] = n["flow"]
        return f'vless://{n.get("uuid")}@{n["server"]}:{n["port"]}?{urllib.parse.urlencode(q)}#{name}'
    if typ == "trojan":
        return f'trojan://{urllib.parse.quote(str(n.get("password") or ""))}@{n["server"]}:{n["port"]}?{urllib.parse.urlencode(q)}#{name}'
    if typ == "hysteria2":
        return f'hysteria2://{urllib.parse.quote(str(n.get("password") or ""))}@{n["server"]}:{n["port"]}?{urllib.parse.urlencode(q)}#{name}'
    return None


def write_sub(path: Path, nodes, as_uri=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if as_uri:
        uris = [u for u in (to_uri(n) for n in nodes) if u]
        path.write_text(base64.b64encode("\n".join(uris).encode()).decode())
    else:
        data = {"proxies": [to_clash(n) for n in nodes]}
        path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=120))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", action="store_true", help="启用 TCP 存活测试")
    ap.add_argument("--limit", type=int, default=0, help="只处理前 N 个节点（测试用）")
    args = ap.parse_args()

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    results = [fetch_source(s) for s in SOURCES]
    sources_meta = [{"name": r["name"], "ok": r["ok"], "count": r["count"], "error": r["error"]} for r in results]

    # dedupe by node key, keep first occurrence and record sources
    merged, seen = [], {}
    for r in results:
        for n in r["nodes"]:
            k = node_key(n)
            if k in seen:
                continue
            seen[k] = True
            n["source"] = r["name"]
            merged.append(n)
    if args.limit:
        merged = merged[:args.limit]

    tested = len(merged)
    alive = []
    if args.probe:
        with ThreadPoolExecutor(max_workers=64) as ex:
            lat = list(ex.map(tcp_probe, merged))
        for n, l in zip(merged, lat):
            if l is not None:
                n["latency"] = l
                alive.append(n)
    else:
        for n in merged:
            n["latency"] = None
        alive = merged

    # geo
    hosts = sorted({n["server"] for n in alive})
    ips, geo = geo_lookup(hosts) if hosts else ({}, {})
    for n in alive:
        ip = ips.get(n["server"])
        row = geo.get(ip) or {}
        n["geo"] = {"ip": ip, "country": row.get("country"), "cc": row.get("countryCode"),
                    "city": row.get("city"), "isp": row.get("isp")}

    # bucket
    buckets = defaultdict(list)
    for n in alive:
        cc = (n.get("geo") or {}).get("cc")
        if not cc or cc not in REGION_MAP:
            buckets["other"].append(n)
            continue
        big, sub = REGION_MAP[cc]
        n["bucket"] = {"big": big, "sub": sub, "cc": cc.lower()}
        buckets[cc.lower()].append(n)
        # 欧洲 / 中东的 sub 与 big 同名，不能重复 append，否则订阅里每个节点出现两次
        if sub != big:
            buckets[sub].append(n)
        buckets[big].append(n)
    buckets["all"] = alive

    subs_dir = ROOT / "subs"
    if subs_dir.exists():
        for f in subs_dir.glob("*"):
            f.unlink()
    for bid, nodes in buckets.items():
        nodes.sort(key=lambda x: (x.get("latency") is None, x.get("latency") or 9999))
        if not nodes:
            continue
        write_sub(subs_dir / f"{bid}.yaml", nodes)
        write_sub(subs_dir / f"{bid}.txt", nodes, as_uri=True)

    # index
    index_buckets = []
    for bid, nodes in sorted(buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if bid == "all" or not nodes:
            continue
        lats = [n["latency"] for n in nodes if n.get("latency")]
        level = "country" if len(bid) == 2 and bid != "all" else ("sub" if "-" in bid else "big")
        parent = REGION_MAP[bid.upper()][0] if level == "country" else None
        index_buckets.append({
            "id": bid,
            "name": REGION_NAMES.get(bid, bid.upper() if level == "country" else bid),
            "level": level,
            "parent": parent,
            "count": len(nodes),
            "share": round(len(nodes) / len(alive), 3) if alive else None,
            "median_latency": round(statistics.median(lats)) if lats else None,
            "sub_yaml": f"subs/{bid}.yaml",
            "sub_txt": f"subs/{bid}.txt",
        })
    index = {
        "updated_at": now,
        "probe": {"type": "tcp" if args.probe else "none",
                  "location": "github-actions runner (overseas)",
                  "note": "延迟是海外探针到节点的 TCP 握手耗时，只代表存活，不代表国内晚高峰速度"},
        "total": len(alive),
        "tested": tested,
        "sources": sources_meta,
        "buckets": index_buckets,
    }
    (ROOT / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2))
    nodes_out = [{
        "name": n["name"], "type": n["type"], "server": n["server"], "port": n["port"],
        "latency": n.get("latency"), "geo": n.get("geo"), "bucket": n.get("bucket"), "source": n.get("source"),
    } for n in alive]
    (ROOT / "nodes.json").write_text(json.dumps({"updated_at": now, "nodes": nodes_out}, ensure_ascii=False, indent=2))
    print(f'updated={now} tested={tested} alive={len(alive)} buckets={len(index_buckets)}')


if __name__ == "__main__":
    main()
