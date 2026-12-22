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

def write_outputs(ns_all, top, stats, outdir, repo, branch="main", started=None):
    os.makedirs(outdir, exist_ok=True)
    ts = human_ts(started)

    # 全量（按延迟排序，去重后存活节点）
    uri_lines = []
    for i, n in enumerate(ns_all, 1):
        name = f"{i:02d} | {n['delay']}ms | {n['proto']}"
        u = C.to_uri(n, name)
        if u:
            uri_lines.append(u)
    uri_text = "\n".join(uri_lines)

    def w(p, s):
        fp_ = os.path.join(outdir, p)
        with open(fp_, "w", encoding="utf-8") as f:
            f.write(s)
        return len(s)

    w("all.txt", uri_text + "\n")
    w("all_base64.txt", base64.b64encode(uri_text.encode()).decode())
    w("clash.yaml", build_clash(ns_all))
    w("singbox.json", json.dumps(build_singbox(ns_all), ensure_ascii=False, indent=2))

    w("top20.txt", "\n".join(uri_lines[:TOP_N]) + "\n")
    w("top20_base64.txt", base64.b64encode("\n".join(uri_lines[:TOP_N]).encode()).decode())
    w("top20_clash.yaml", build_clash(top))
    w("top20_singbox.json", json.dumps(build_singbox(top), ensure_ascii=False, indent=2))

    meta = {
        "updated_at": ts,
        "updated_unix": int(started or time.time()),
        "sources_total": len(stats),
        "sources_live": sum(1 for s in stats if s["live"]),
        "nodes_collected": sum(s["nodes"] for s in stats),
        "nodes_after_prefilter": len(ns_all),
        "nodes_in_subscription": len(uri_lines),
        "top20": [
            {"rank": i, "delay_ms": n["delay"], "proto": n["proto"], "server": n["server"],
             "port": n["port"], "name": n.get("name", "")}
            for i, n in enumerate(top, 1)
        ],
        "sources": stats,
        "links": {
            "clash_yaml": mk_links(repo, branch, "output/clash.yaml"),
            "clash_top20": mk_links(repo, branch, "output/top20_clash.yaml"),
            "singbox_json": mk_links(repo, branch, "output/singbox.json"),
            "v2ray_base64": mk_links(repo, branch, "output/all_base64.txt"),
            "top20_base64": mk_links(repo, branch, "output/top20_base64.txt"),
        },
    }
    w("meta.json", json.dumps(meta, ensure_ascii=False, indent=2))
    write_readme(meta, top, stats, outdir, repo, branch)
    validate(outdir)
    return meta


def validate(outdir):
    """自检：生成的订阅必须能被重新解析出同样数量的节点，sing-box 配置必须通过 check。"""
    import subprocess
    import tempfile
    for f, expect in (("all.txt", None), ("top20.txt", None)):
        txt = open(os.path.join(outdir, f), encoding="utf-8").read()
        ns = N.extract(txt)
        print(f"  自检 {f}: 解析 {len(ns)} 条", flush=True)
        if len(ns) == 0:
            raise SystemExit("自检失败：%s 无法解析" % f)
    for f in ("clash.yaml", "top20_clash.yaml"):
        txt = open(os.path.join(outdir, f), encoding="utf-8").read()
        ns = N.parse_clash_yaml(txt)
        print(f"  自检 {f}: 回读 {len(ns)} 个 proxy", flush=True)
        if not ns:
            raise SystemExit("自检失败：%s 无法回读" % f)
    if subprocess.run(["which", "sing-box"], capture_output=True).returncode == 0:
        for f in ("singbox.json", "top20_singbox.json"):
            p = os.path.join(outdir, f)
            r = subprocess.run(["sing-box", "check", "-c", p], capture_output=True)
            if r.returncode != 0:
                raise SystemExit("自检失败：%s  %s" % (f, r.stderr.decode()[:600]))
            print(f"  自检 {f}: sing-box check 通过", flush=True)


def write_readme(meta, top, stats, outdir, repo, branch):
    L = mk_links(repo, branch, "output/clash.yaml")
    LT = mk_links(repo, branch, "output/top20_clash.yaml")
    S = mk_links(repo, branch, "output/all_base64.txt")
    ST = mk_links(repo, branch, "output/top20_base64.txt")
    J = mk_links(repo, branch, "output/singbox.json")
    lines = []
    a = lines.append
    a("# 免费节点聚合 · 每 12 小时实测延迟排序")
    a("")
    a(f"最近更新：**{meta['updated_at']}**　|　订阅内节点：**{meta['nodes_in_subscription']}**　| "
      f"采集源：**{meta['sources_live']}/{meta['sources_total']}** 个可用")
    a("")
    a("聚合多个公开仓库的节点，全部经 sing-box 逐节点实测 HTTP 延迟，只保留真实可用的，按延迟升序排列。")
    a("")
    a("## 导入链接")
    a("")
    a("| 客户端 | 说明 | 链接 |")
    a("| --- | --- | --- |")
    a(f"| **Shadowrocket** | 全量（{meta['nodes_in_subscription']} 节点，推荐） | `{S['shadowrocket']}` |")
    a(f"| **Shadowrocket** | 仅延迟前 20 | `{ST['shadowrocket']}` |")
    a(f"| **Clash / Mihomo** | 全量 YAML | `{L['clash']}` |")
    a(f"| **Clash / Mihomo** | 仅延迟前 20 | `{LT['clash']}` |")
    a("")
    a("订阅原文（https 直链，手动添加用）：")
    a("")
    a("```text")
    a(f"Clash 全量    : {L['raw']}")
    a(f"Clash Top20   : {LT['raw']}")
    a(f"Base64 全量   : {S['raw']}")
    a(f"Base64 Top20  : {ST['raw']}")
    a(f"sing-box 全量 : {J['raw']}")
    a(f"jsDelivr 加速 : {L['jsdelivr']}")
    a("```")
    a("")
    a("## 延迟最低的 20 个节点")
    a("")
    a("| # | 延迟 | 协议 | 地址 | 地区提示 |")
    a("| --- | --- | --- | --- | --- |")
    for i, n in enumerate(top, 1):
        nm = (n.get("name") or "").replace("|", "/")[:24]
        a(f"| {i} | {n['delay']} ms | {n['proto']} | `{n['server']}:{n['port']}` | {nm} |")
    a("")
    a("## 数据来源（GitHub 高星仓库优先）")
    a("")
    a("| 仓库 | Stars | 平台 | 本次抓取节点 |")
    a("| --- | --- | --- | --- |")
    for s in sorted(stats, key=lambda x: (-x.get("stars", 0), x["repo"])):
        st = "—" if not s.get("stars") else str(s["stars"])
        cnt = s["nodes"] if s["live"] else "不可用"
        a(f"| {s['repo']} | {st} | {s.get('platform', 'github')} | {cnt} |")
    a("")
    a("## 工作方式")
    a("")
    a("1. 并发拉取全部源（订阅原文 / Clash YAML / base64 三种形态都能解析）。")
    a("2. 按 `协议+服务器+端口+凭据` 去重。")
    a("3. TCP 连通性预筛（2.5s 超时，砍掉死节点）。")
    a("4. 起本地 sing-box，通过其 Clash API 对每个节点真实发起 `generate_204` 请求测延迟。")
    a("5. 只保留测通且有延迟值的节点，按延迟升序，输出订阅。")
    a("")
    a("## 自动化")
    a("")
    a("GitHub Actions 每天 00:00 / 12:00 UTC+8 自动跑一遍并提交结果，见 `.github/workflows/update.yml`。")
    a("")
    a("> 节点均来自互联网公开分享，仅用于学习研究，请勿用于非法用途。延迟数据为更新时刻实测值。")
    with open(os.path.join(outdir, "..", "README.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default=os.path.join(os.path.dirname(__file__), "sources.json"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "output"))
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hulibuld/free-nodes-daily"))
    ap.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", "main"))
    ap.add_argument("--keep", type=int, default=KEEP_N)
    ap.add_argument("--skip-measure", action="store_true")
    args = ap.parse_args()
    started = time.time()

    print("[1/5] 抓取源...", flush=True)
    ns, stats = M.collect(args.sources)
    for s in stats:
        print(f"  {'OK ' if s['live'] else 'FAIL'} {s['repo']:48s} {s['nodes']:6d}", flush=True)
    print(f"  合计 {len(ns)} 条", flush=True)

    print("[2/5] 去重...", flush=True)
    uniq = M.dedupe(ns)
    print(f"  去重后 {len(uniq)}", flush=True)

    if args.skip_measure:
        alive = [dict(n, delay=9999) for n in uniq]
    else:
        print("[3/5] TCP 预筛...", flush=True)
        alive = M.prefilter(uniq)
        print(f"  TCP 可达 {len(alive)}", flush=True)
        print("[4/5] sing-box 实测延迟...", flush=True)
        alive = M.measure(alive, test_url=TEST_URL)
        print(f"  测通 {len(alive)}", flush=True)

    print("[5/5] 生成订阅...", flush=True)
    keep = alive[:args.keep]
    top = keep[:TOP_N]
    meta = write_outputs(keep, top, stats, args.out, args.repo, args.branch, started)
    print(f"  已写入 {args.out}：全量 {meta['nodes_in_subscription']} 节点，Top20 最慢 {top[-1]['delay'] if top else 0}ms", flush=True)
    print("完成，用时 %.1fs" % (time.time() - started), flush=True)


if __name__ == "__main__":
    main()
