"""主流程：抓取 -> 去重 -> 预筛 -> 实测延迟 -> 只保留前 N -> 生成订阅与 README。"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.parse as up

import nodes as N
import convert as C
import measure as M

TOP_N = 20
KEEP_N = 100
TEST_URL = "http://www.gstatic.com/generate_204"


def build_clash(ns):
    proxies = []
    names = []
    for i, n in enumerate(ns, 1):
        name = f"{i:02d} | {n['delay']}ms | {n['server']}:{n['port']} | {n['proto']}"
        c = C.clash_proxy(n, name)
        if c:
            proxies.append(c)
            names.append(name)
    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "external-controller": "127.0.0.1:9090",
        "dns": {
            "enable": True,
            "ipv6": False,
            "nameserver": ["223.5.5.5", "119.29.29.29"],
        },
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["自动选择"] + names},
            {"name": "自动选择", "type": "url-test", "proxies": names,
             "url": TEST_URL, "interval": 300, "tolerance": 80},
        ],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,PROXY"],
    }
    return yaml_dump(doc)


def yaml_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if v is None:
        return "null"
    s = str(v)
    if s == "" or re.search(r"[\\:#{}\[\],&*?|>%@`'\"]", s) or s != s.strip() or s in ("true", "false", "null", "yes", "no"):
        return json.dumps(s, ensure_ascii=False)
    return s


def yaml_dump(obj, indent=0):
    """够用的 YAML 输出，避免引入 PyYAML 依赖。"""
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{yaml_scalar(k)}:")
                lines.append(yaml_dump(v, indent + 1))
            elif isinstance(v, (dict, list)):
                lines.append(f"{pad}{yaml_scalar(k)}: {'[]' if isinstance(v, list) else '{}'}")
            else:
                lines.append(f"{pad}{yaml_scalar(k)}: {yaml_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                body = yaml_dump(item, indent + 1).splitlines()
                body[0] = body[0].lstrip()
                lines.append(f"{pad}- {body[0]}")
                lines.extend(body[1:])
            else:
                lines.append(f"{pad}- {yaml_scalar(item)}")
    return "\n".join(lines)


def build_singbox(ns):
    outs = []
    names = []
    for i, n in enumerate(ns, 1):
        name = f"{i:02d} | {n['delay']}ms | {n['server']}:{n['port']} | {n['proto']}"
        o = C.singbox_outbound(n, name)
        if o:
            outs.append(o)
            names.append(name)
    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "ali", "type": "udp", "server": "223.5.5.5", "detour": "direct"},
                {"tag": "proxy-dns", "type": "https", "server": "1.1.1.1", "detour": "PROXY"},
            ],
            "final": "proxy-dns",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}],
        "outbounds": outs + [
            {"type": "selector", "tag": "PROXY", "outbounds": ["自动选择"] + names, "default": "自动选择"},
            {"type": "urltest", "tag": "自动选择", "outbounds": names, "url": TEST_URL,
             "interval": "5m", "tolerance": 80},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "default_domain_resolver": "ali",
            "rules": [{"action": "route", "ip_is_private": True, "outbound": "direct"}],
            "final": "PROXY",
        },
    }


def mk_links(repo, branch, path):
    raw = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
    jsdelivr = f"https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}"
    sr_inner = base64.b64encode(raw.encode()).decode()
    return {
        "raw": raw,
        "jsdelivr": jsdelivr,
        "shadowrocket": "shadowrocket://add/sub://" + sr_inner,
        "clash": "clash://install-config?url=" + up.quote(raw, safe=""),
        "clash_jsdelivr": "clash://install-config?url=" + up.quote(jsdelivr, safe=""),
    }


def human_ts(ts=None):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))

def write_outputs(top, full, stats, outdir, repo, branch="main", started=None, healed=None):
    """主订阅只含延迟前 20，任何设备导入 raw 后就是 20 个节点。全量另存备查。"""
    os.makedirs(outdir, exist_ok=True)
    ts = human_ts(started)

    def uris(seq):
        out = []
        for i, n in enumerate(seq, 1):
            u = C.to_uri(n, f"{i:02d} | {n['delay']}ms | {n['proto']}")
            if u:
                out.append(u)
        return out

    top_uris = uris(top)
    full_uris = uris(full)

    def w(path, text):
        with open(os.path.join(outdir, path), "w", encoding="utf-8") as f:
            f.write(text)

    # —— 主订阅（设备导入走这三个）——
    w("clash.yaml", build_clash(top))
    w("base64.txt", base64.b64encode("\n".join(top_uris).encode()).decode())
    w("singbox.json", json.dumps(build_singbox(top), ensure_ascii=False, indent=2))
    w("plain.txt", "\n".join(top_uris) + "\n")

    # —— 全量（备查，不建议直接导入）——
    w("full_clash.yaml", build_clash(full))
    w("full_base64.txt", base64.b64encode("\n".join(full_uris).encode()).decode())

    meta = {
        "updated_at": ts,
        "updated_unix": int(started or time.time()),
        "nodes_in_subscription": len(top_uris),
        "nodes_measured_total": len(full),
        "sources_total": len(stats),
        "sources_live": sum(1 for s in stats if s["live"]),
        "top": [{"rank": i, "delay_ms": n["delay"], "proto": n["proto"],
                 "server": n["server"], "port": n["port"], "name": n.get("name", "")}
                for i, n in enumerate(top, 1)],
        "sources": stats,
        "healed": healed or [],
        "links": {
            "clash": mk_links(repo, branch, "output/clash.yaml"),
            "base64": mk_links(repo, branch, "output/base64.txt"),
            "singbox": mk_links(repo, branch, "output/singbox.json"),
            "full_clash": mk_links(repo, branch, "output/full_clash.yaml"),
        },
    }
    w("meta.json", json.dumps(meta, ensure_ascii=False, indent=2))
    write_readme(meta, top, stats, outdir, repo, branch)
    validate(outdir, len(top_uris))
    return meta


def write_readme(meta, top, stats, outdir, repo, branch):
    C_ = mk_links(repo, branch, "output/clash.yaml")
    B_ = mk_links(repo, branch, "output/base64.txt")
    J_ = mk_links(repo, branch, "output/singbox.json")
    F_ = mk_links(repo, branch, "output/full_clash.yaml")
    n = meta["nodes_in_subscription"]
    L = []
    a = L.append
    a("# 免费节点订阅 · 延迟最低的 %d 个" % n)
    a("")
    a("订阅里**只有 %d 个节点**，是从 %d 个公开源、%d 条候选里实测筛出来的最快那批。"
      % (n, meta["sources_live"], meta["nodes_measured_total"]))
    a("在任何设备上导入下面的 raw 链接，拿到的就是这 %d 个，不会塞给你几百个死节点。" % n)
    a("")
    a("最近更新：**%s**" % meta["updated_at"])
    a("")
    a("## 一键导入")
    a("")
    a("| 客户端 | 直接点 | 手动粘贴的 raw 地址 |")
    a("| --- | --- | --- |")
    a("| **Shadowrocket / 小火箭** | `%s` | `%s` |" % (B_["shadowrocket"], B_["raw"]))
    a("| **Clash / Mihomo / Verge** | `%s` | `%s` |" % (C_["clash"], C_["raw"]))
    a("| **sing-box** | — | `%s` |" % J_["raw"])
    a("")
    a("raw 在境内访问不畅时，把域名换成 jsDelivr 加速：")
    a("")
    a("```text")
    a(C_["jsdelivr"])
    a("```")
    a("")
    a("## 全部 %d 个节点（按延迟升序）" % n)
    a("")
    a("| # | 延迟 | 协议 | 地址 | 备注 |")
    a("| --- | --- | --- | --- | --- |")
    for i, x in enumerate(top, 1):
        nm = (x.get("name") or "").replace("|", "/")[:26]
        a("| %d | %d ms | %s | `%s:%d` | %s |" % (i, x["delay"], x["proto"], x["server"], x["port"], nm))
    a("")
    a("## 采集源")
    a("")
    a("| 仓库 | Stars | 平台 | 抓到 |")
    a("| --- | --- | --- | --- |")
    for s in sorted(stats, key=lambda x: (-x.get("stars", 0), x["repo"])):
        st = "—" if not s.get("stars") else str(s["stars"])
        a("| %s | %s | %s | %s |" % (s["repo"], st, s.get("platform", "github"),
                                      s["nodes"] if s["live"] else "不可用"))
    a("")
    a("## 怎么筛的")
    a("")
    a("1. 并发拉全部源，解析分享链接 / base64 / Clash YAML 三种形态；")
    a("2. 按 `协议+服务器+端口+凭据` 去重；")
    a("3. TCP 预筛砍掉死节点；")
    a("4. 起 sing-box，通过 Clash API 对每个节点真实请求 `generate_204` 测延迟；")
    a("5. 只留测通且有延迟值的，升序取前 %d。" % n)
    a("")
    a("- 全量 %d 条在 `output/full_clash.yaml`，仅供排查，不建议导入。" % meta["nodes_measured_total"])
    a("- 生成后会自检：base64 回读节点数、Clash 回读 proxy 数、sing-box `check` 全过才提交。")
    a("")
    a("## 跟上上游更新")
    a("")
    a("每次运行都是重新抓取上游，所以上游更新后，本仓库下一次运行就接上最新的一版。")
    a("")
    a("上游换链接也不会断，三层兜底：")
    a("")
    a("1. 日期占位符：按日期命名的文件（如 clash20261222.yml）每次自动换成当天；")
    a("2. 目录自动发现：整源拉到 0 节点时，去仓库列出所有文件，按关键词加日期排序挑最像订阅的再试；")
    a("3. README 反查：还找不到就从仓库 README 里挖订阅地址，连仓库换域名也能捡回来。")
    a("")
    a("命中新地址后会写回 scripts/sources.json，下次直接用。")
    a("")
    a("## 自动化")
    a("")
    a("全部在 GitHub Actions 云端跑，每天 **00:00 / 12:00**（UTC+9）各一次，结果自动提交回本仓库。")
    a("延迟由云端 runner 测出，反映的是 runner 所在网络到达各节点的速度。")
    a("")
    a("> 节点来自互联网公开分享，仅供学习研究，请勿用于非法用途。")
    with open(os.path.join(outdir, "..", "README.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


def persist_healed(sources_path, healed):
    """把自愈发现的新地址写回 sources.json，下次直接用，不再重复发现。"""
    try:
        cfg = json.load(open(sources_path, encoding="utf-8"))
    except Exception:
        return
    by_name = {h["repo"]: h["new_url"] for h in healed}
    changed = 0
    for s in cfg["sources"]:
        u = by_name.get(s["name"])
        if not u:
            continue
        if u not in s.get("urls", []):
            # 新地址已实测可用，旧死链不必再留着
            s["urls"] = [u]
            changed += 1
    if changed:
        with open(sources_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        print("  已把 %d 个新地址写回 sources.json" % changed, flush=True)


def validate(outdir, expect):
    """自检：主订阅必须正好解析出 expect 个节点，配置必须能被 sing-box 接受。"""
    import subprocess
    b64 = open(os.path.join(outdir, "base64.txt"), encoding="utf-8").read().strip()
    got = len(N.extract(base64.b64decode(b64).decode()))
    print("  自检 base64.txt: %d 条" % got, flush=True)
    if got != expect:
        raise SystemExit("自检失败：base64.txt 期望 %d 条，实际 %d 条" % (expect, got))
    for f in ("clash.yaml", "full_clash.yaml"):
        cnt = len(N.parse_clash_yaml(open(os.path.join(outdir, f), encoding="utf-8").read()))
        print("  自检 %s: 回读 %d 个 proxy" % (f, cnt), flush=True)
        if cnt == 0:
            raise SystemExit("自检失败：%s 回读为空" % f)
    if subprocess.run(["which", "sing-box"], capture_output=True).returncode == 0:
        r = subprocess.run(["sing-box", "check", "-c", os.path.join(outdir, "singbox.json")],
                           capture_output=True)
        if r.returncode != 0:
            raise SystemExit("自检失败：singbox.json  " + r.stderr.decode()[:500])
        print("  自检 singbox.json: check 通过", flush=True)

def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--sources", default=os.path.join(here, "sources.json"))
    ap.add_argument("--out", default=os.path.join(here, "..", "output"))
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hulibuld/free-nodes-daily"))
    ap.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", "main"))
    ap.add_argument("--top", type=int, default=TOP_N)
    ap.add_argument("--keep", type=int, default=KEEP_N)
    args = ap.parse_args()
    started = time.time()

    print("[1/5] 抓取源...", flush=True)
    ns, stats, healed = M.collect(args.sources)
    if healed:
        print("  自愈 %d 个源" % len(healed), flush=True)
        persist_healed(args.sources, healed)
    for s in stats:
        print("  %s %-46s %6d" % ("OK  " if s["live"] else "FAIL", s["repo"], s["nodes"]), flush=True)
    print("  合计 %d 条" % len(ns), flush=True)

    print("[2/5] 去重...", flush=True)
    uniq = M.dedupe(ns)
    print("  去重后 %d" % len(uniq), flush=True)

    print("[3/5] TCP 预筛...", flush=True)
    alive = M.prefilter(uniq)
    print("  TCP 可达 %d" % len(alive), flush=True)

    print("[4/5] sing-box 实测延迟...", flush=True)
    measured = M.measure(alive, test_url=TEST_URL)
    print("  测通 %d" % len(measured), flush=True)
    if not measured:
        raise SystemExit("没有任何节点测通，放弃更新（保留上一版）")

    print("[5/5] 生成订阅...", flush=True)
    top = measured[:args.top]
    full = measured[:args.keep]
    meta = write_outputs(top, full, stats, args.out, args.repo, args.branch, started, healed)
    print("  主订阅 %d 个，最慢 %dms；全量 %d 个备查"
          % (meta["nodes_in_subscription"], top[-1]["delay"], len(full)), flush=True)
    print("完成，用时 %.1fs" % (time.time() - started), flush=True)


if __name__ == "__main__":
    main()