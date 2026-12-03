#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check.py —— 输入一个域名，输出三件事：
   1. 有哪些存活子域
   2. 哪些子域的 IP 和主站不一样   ← 今晚那个洞就是从这发现的
   3. 哪些页面标题里有不该有的词

用法：python3 check.py example.com
只依赖 python3 标准库，手机电脑都能跑。
"""
import sys, json, re, ssl, socket, urllib.request
import concurrent.futures as cf
from collections import defaultdict

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"}

# 标题里出现这些词就报警（可以自己加）
BAD_WORDS = ["博彩", "彩票", "赌", "pc28", "28预测", "开奖", "投注", "下注", "娱乐城",
             "真人", "百家乐", "棋牌", "老虎机", "试玩", "返水", "洗钱", "代充"]

# 标题出现这些，说明是入口类页面，值得记下来（不等于漏洞）
ENTRY_WORDS = ["后台", "管理", "登录", "登陆", "admin", "系统", "控制台", "运维"]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def get_subs(domain):
    """从证书透明度日志拉子域，无需任何外部工具"""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        data = json.load(urllib.request.urlopen(
            urllib.request.Request(url, headers=UA), timeout=45))
    except Exception as e:
        print(f"  [!] 证书日志取数失败：{type(e).__name__}，先只查主域")
        return [domain]
    out = set()
    for row in data:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n.endswith(domain) and len(n) < 200:
                out.add(n)
    return sorted(out)


def probe(host):
    """访问首页，拿状态码、IP、标题"""
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        return None
    for scheme in ("https", "http"):
        try:
            r = urllib.request.urlopen(
                urllib.request.Request(f"{scheme}://{host}", headers=UA),
                timeout=10, context=ctx)
            raw = r.read(20000)
            try:
                body = raw.decode("utf-8")
            except UnicodeDecodeError:
                body = raw.decode("gbk", "ignore")
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:60] if m else ""
            return {"host": host, "ip": ip, "url": r.url, "status": r.status,
                    "title": title}
        except Exception:
            continue
    return {"host": host, "ip": ip, "url": "", "status": 0, "title": ""}


def main(domain):
    domain = domain.strip().lower().replace("http://", "").replace("https://", "").strip("/")
    print(f"\n正在查 {domain} ……\n")

    subs = get_subs(domain)
    print(f"[1] 证书日志里找到 {len(subs)} 个子域")

    # 主站基线
    base = probe(domain)
    base_ip = base["ip"] if base else "?"
    print(f"[2] 主站 {domain} 解析到 {base_ip}\n")

    # 并发探测
    results = []
    with cf.ThreadPoolExecutor(20) as ex:
        for r in ex.map(probe, subs):
            if r and r["status"]:
                results.append(r)

    print(f"[3] 存活 {len(results)} 个\n")

    # ---- 关键对比 1：IP 和主站不同的 ----
    by_ip = defaultdict(list)
    for r in results:
        by_ip[r["ip"]].append(r)

    print("=" * 60)
    print("⚠  IP 和主站不一样的（重点看这里）")
    print("=" * 60)
    odd = 0
    for ip, group in sorted(by_ip.items(), key=lambda x: -len(x[1])):
        if ip == base_ip:
            continue
        odd += len(group)
        print(f"\n  {ip}  （{len(group)} 个）")
        for r in group[:20]:
            mark = ""
            hit = [w for w in BAD_WORDS if w in r["title"]]
            if hit:
                mark = f"  ← 标题含「{hit[0]}」"
            print(f"    {r['host']:<38} [{r['status']}] {r['title']}{mark}")
    if odd == 0:
        print("\n  没有。所有子域都在主站那台机器上，这块可以放心。")

    # ---- 关键对比 2：标题里有敏感词的 ----
    print("\n" + "=" * 60)
    print("⚠  标题里出现敏感词的")
    print("=" * 60)
    bad = [r for r in results if any(w in r["title"] for w in BAD_WORDS)]
    if bad:
        for r in bad:
            hit = [w for w in BAD_WORDS if w in r["title"]][0]
            print(f"  {r['host']:<38} {r['ip']:<16} 「{hit}」  {r['title']}")
    else:
        print("\n  没有。")

    # ---- 额外：入口类页面 ----
    print("\n" + "=" * 60)
    print("ℹ  入口类页面（看到后台/登录就记下来，别去试密码）")
    print("=" * 60)
    entry = [r for r in results
             if any(w in r["title"].lower() for w in ENTRY_WORDS)]
    if entry:
        for r in entry:
            print(f"  {r['host']:<38} {r['ip']:<16} {r['title']}")
    else:
        print("\n  没有。")

    # 存一份，方便回头查
    with open("check_result.json", "w", encoding="utf-8") as f:
        json.dump({"domain": domain, "base_ip": base_ip, "alive": results},
                  f, ensure_ascii=False, indent=1)
    print(f"\n完整结果已存到 check_result.json")

    # ---- 最后给一句人话 ----
    print("\n" + "-" * 60)
    if odd:
        print(f"结论：有 {odd} 个子域的 IP 和主站不同，去浏览器打开看看内容。")
    elif bad:
        print("结论：IP 都在主站上，但标题有问题，值得点开看。")
    else:
        print("结论：这台机器的资产看起来比较整齐，可以考虑换一个目标。")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("用法: python3 check.py 域名")
        sys.exit(1)
    main(sys.argv[1])
