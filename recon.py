#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recon.py — 零依赖最小 recon，手机也能跑
用法: python3 recon.py example.com
子域来源: crt.sh 证书透明度日志(免费公开) → HTTP 探测 → SQLite
"""
import sys, json, re
import sqlite3, ssl, urllib.request
import concurrent.futures as cf

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
DB = "recon.db"


def subs_from_crtsh(domain):
    """从证书透明度日志拉子域，无需任何外部工具"""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers=UA)
        data = json.load(urllib.request.urlopen(req, timeout=40))
    except Exception as e:
        print(f"[!] crt.sh 取数失败: {type(e).__name__} {e}")
        return [domain]
    out = set()
    for row in data:
        for name in str(row.get("name_value", "")).split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and len(name) < 200:
                out.add(name)
    return sorted(out) or [domain]


def probe(host):
    """依次试 https / http，拿状态码、Server、标题"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(f"{scheme}://{host}", headers=UA)
            r = urllib.request.urlopen(req, timeout=8, context=ctx)
            body = r.read(8192).decode("utf-8", "ignore")
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            return {
                "host": host,
                "url": r.url[:200],
                "status": r.status,
                "server": (r.headers.get("Server") or "")[:60],
                "title": (m.group(1).strip()[:60] if m else ""),
            }
        except Exception:
            continue
    return None


def main(domain):
    domain = domain.strip().lower()
    hosts = subs_from_crtsh(domain)
    print(f"[1] crt.sh 里找到 {len(hosts)} 个子域\n")

    alive = []
    with cf.ThreadPoolExecutor(16) as ex:
        for r in ex.map(probe, hosts):
            if not r:
                continue
            alive.append(r)
            print(f'  {r["status"]:<4} {r["url"][:60]:<60} {r["title"][:36]}')

    db = sqlite3.connect(DB)
    db.execute("""CREATE TABLE IF NOT EXISTS asset(
        host TEXT PRIMARY KEY, url TEXT, status INT,
        server TEXT, title TEXT)""")
    db.executemany(
        "INSERT OR REPLACE INTO asset VALUES(?,?,?,?,?)",
        [(a["host"], a["url"], a["status"], a["server"], a["title"]) for a in alive],
    )
    db.commit()
    db.close()

    print(f"\n[2] 存活 {len(alive)} 个 → 已写入 {DB}")
    if alive:
        print("[3] 值得先看的（有标题、非默认页）:")
        for a in alive[:10]:
            if a["title"] and "welcome" not in a["title"].lower():
                print(f'    {a["url"]}  [{a["status"]}] {a["title"]}')


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "example.com")
