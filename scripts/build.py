"""主流程编排：抓取 -> 去重 -> 预筛 -> sing-box 验活 -> 抗封锁协议过滤 -> 中国大陆/亚洲(CN/HK/JP/TW)云端测速 -> 多样性筛选 -> 导出与自检。"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import math
import os
import shutil
import subprocess
import tempfile
import time
import urllib.parse as up

import yaml

import probe as P
import sources as S
from node import Node, extract

TEST_URL = "https://www.gstatic.com/generate_204"
SAGERNET_GEOSITE_CN = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
SAGERNET_GEOIP_CN = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
FAKE_IP_FILTER = [
    "*.lan",
    "*.local",
    "localhost.ptlogin2.qq.com",
    "+.msftconnecttest.com",
    "+.msftncsi.com",
    "time.*.com",
    "ntp.*.com",
    "+.stun.*.*",
]


def _node_label(rank: int, rec: dict) -> str:
    n: Node = rec["node"]
    cc = rec["country"]
    flag = P.country_flag(cc)
    ms = rec["delay"]
    return f"{rank:02d} | {flag}{cc} | {ms}ms | {n.proto}"


def build_clash(records: list[dict]) -> str:
    proxies, names = [], []
    for i, r in enumerate(records, 1):
        name = _node_label(i, r)
        c = r["node"].to_clash(name)
        if c:
            proxies.append(c)
            names.append(name)
    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": "127.0.0.1:9090",
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": FAKE_IP_FILTER,
            "respect-rules": True,
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "fallback": ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"],
            "fallback-filter": {"geoip": True, "geoip-code": "CN", "ipcidr": ["240.0.0.0/4", "127.0.0.0/8"]},
        },
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PROXY", "type": "select", "proxies": ["自动选择"] + names},
            {"name": "自动选择", "type": "url-test", "proxies": names, "url": TEST_URL, "interval": 300, "tolerance": 50},
        ],
        "rules": ["GEOIP,LAN,DIRECT", "GEOIP,CN,DIRECT", "MATCH,PROXY"],
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def build_singbox(records: list[dict]) -> dict:
    outs, names = [], []
    for i, r in enumerate(records, 1):
        name = _node_label(i, r)
        o = r["node"].to_singbox(name)
        if o:
            outs.append(o)
            names.append(name)
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {"type": "udp", "tag": "local", "server": "223.5.5.5", "server_port": 53},
                {"type": "https", "tag": "remote", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "PROXY"},
            ],
            "rules": [{"rule_set": "geosite-cn", "action": "route", "server": "local"}],
            "final": "remote",
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}],
        "outbounds": outs + [
            {"type": "selector", "tag": "PROXY", "outbounds": ["自动选择"] + names, "default": "自动选择"},
            {"type": "urltest", "tag": "自动选择", "outbounds": names, "url": TEST_URL, "interval": "5m", "tolerance": 50},
            {"type": "direct", "tag": "DIRECT"},
        ],
        "route": {
            "default_domain_resolver": "local",
            "auto_detect_interface": True,
            "rule_set": [
                {"type": "remote", "tag": "geosite-cn", "format": "binary", "url": SAGERNET_GEOSITE_CN, "update_interval": "1d"},
                {"type": "remote", "tag": "geoip-cn", "format": "binary", "url": SAGERNET_GEOIP_CN, "update_interval": "1d"},
            ],
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"ip_is_private": True, "action": "route", "outbound": "DIRECT"},
                {"rule_set": ["geosite-cn", "geoip-cn"], "action": "route", "outbound": "DIRECT"},
            ],
            "final": "PROXY",
        },
        "experimental": {"cache_file": {"enabled": True, "store_dns": True}},
    }


def _links(repo: str, branch: str, path: str, client: str) -> dict[str, str]:
    raw = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
    cdn = f"https://cdn.jsdelivr.net/gh/{repo}@{branch}/{path}"
    out = {"raw": raw, "jsdelivr": cdn}
    if client == "clash":
        out["clash"] = "clash://install-config?url=" + up.quote(raw, safe="")
        out["clash_jsdelivr"] = "clash://install-config?url=" + up.quote(cdn, safe="")
    elif client == "base64":
        out["shadowrocket"] = "shadowrocket://add/sub://" + base64.b64encode(raw.encode()).decode()
        out["shadowrocket_jsdelivr"] = "shadowrocket://add/sub://" + base64.b64encode(cdn.encode()).decode()
    return out


def render_readme(meta: dict, top: list[dict], stats: list[dict]) -> str:
    lk = meta["links"]
    n = meta["nodes_in_subscription"]
    sb_ver = os.environ.get("SING_BOX_VERSION", "1.14.10")
    verified_total = meta.get("nodes_verified_total", meta["nodes_measured_total"])
    node_rows = "\n".join(
        f"| {i} | {r['delay']} ms ({r['vantage']}) | {P.country_flag(r['country'])} {r['country']} | "
        f"{r['node'].proto} | `{r['node'].server}:{r['node'].port}` |"
        for i, r in enumerate(top, 1)
    )
    src_rows = "\n".join(
        f"| {s['repo']} | {'—' if not s.get('stars') else s['stars']} | {s.get('platform', 'github')} | "
        f"{s['nodes'] if s['live'] else '不可用'} |"
        for s in sorted(stats, key=lambda x: (-x.get("stars", 0), x["repo"]))
    )
    return f"""# 免费节点订阅 · 亚洲测速精选 {n} 个

订阅内仅保留 **{n} 个真实可用的高多样性节点**，从 {meta['sources_live']} 个公开源、{verified_total} 条端到端验活候选中筛选得出。

- 最近更新：**{meta['updated_at']}**
- 测速点位：**{meta['asia_vantage_summary']}**（全云端自动测量，不再被美国 Runner 延迟带偏）
- 多样性保障：强制分散 `/24` 网段、共享凭据与重复主机，杜绝单一节点池霸榜

## 订阅地址（复制导入）

| 客户端 | GitHub Raw | jsDelivr 加速（境内推荐） |
| --- | --- | --- |
| **Clash / Mihomo / Verge** | `{lk['clash']['raw']}` | `{lk['clash']['jsdelivr']}` |
| **Shadowrocket / v2rayN (Base64)** | `{lk['base64']['raw']}` | `{lk['base64']['jsdelivr']}` |
| **sing-box (v1.14+)** | `{lk['singbox']['raw']}` | `{lk['singbox']['jsdelivr']}` |

> 快捷协议链接（复制到浏览器地址栏打开）：
> - Clash (jsDelivr): `{lk['clash']['clash_jsdelivr']}`
> - Clash (Raw): `{lk['clash']['clash']}`
> - Shadowrocket (jsDelivr): `{lk['base64']['shadowrocket_jsdelivr']}`
> - Shadowrocket (Raw): `{lk['base64']['shadowrocket']}`

## 全部 {n} 个精选节点（按亚洲延迟升序）

| # | 延迟 / 测速点 | 归属地 | 协议 | 地址 |
| --- | --- | --- | --- | --- |
{node_rows}

## 采集源状态

| 仓库 | Stars | 平台 | 抓到 |
| --- | --- | --- | --- |
{src_rows}

## 两阶段全云端架构（每 6 小时自动更新）

1. **抓取与自愈**：按 `sources.json` 候选顺序 `first-wins` 拉取（支持 UTC+8/UTC 日期模板），死源自动通过仓库目录树与 README 反查自愈并写回；
2. **协议感知预筛**：仅对 TCP 协议做端口预筛，Hysteria2 / TUIC 等 UDP 协议直接放行，避免误杀；
3. **sing-box 双重严苛验活与抗封锁过滤**：先经 `sing-box`（v{sb_ver}）`generate_204` 初筛，剔除裸 SS、明文 VMess/VLESS 及免费额度易炸的 `*.workers.dev`/`*.pages.dev` 节点，再对候选池通过代理真实拉取 `https://github.com/robots.txt`（校验 HTTP 200 与真实正文），直接淘汰只能过 204 但打不开 GitHub 的半残出口；
4. **大陆云端测速（宁缺毋滥，不补位）**：对通过 GitHub 严格验活的候选优先通过中国大陆（`CN`）探针直测 RTT，**只要大陆实测可达 ≥ 10 条，就只输出大陆实测可达节点，不再用 `US-Fallback` 凑数**；
5. **GeoIP 与多样性筛选**：限制同主机、同 `/24` 网段、同凭据及非 REALITY 同 SNI 根域名配额，输出防 DNS 泄露的 Clash Meta 与 sing-box 分流配置，推送后自动清理 jsDelivr 缓存。

> 节点来自互联网公开分享，仅供学习研究，请勿用于非法用途。
"""


def validate(outdir: str, expect: int, expect_full: int | None = None) -> None:
    if expect <= 0:
        raise SystemExit(f"自检失败：订阅节点数必须大于 0（当前 {expect}）")

    try:
        with open(os.path.join(outdir, "base64.txt"), encoding="utf-8") as f:
            got = len(extract(base64.b64decode(f.read().strip()).decode("utf-8", "ignore")))
    except Exception as e:
        raise SystemExit(f"自检失败：base64.txt 解析异常: {e}")
    print(f"  自检 base64.txt: {got} 条", flush=True)
    if got != expect:
        raise SystemExit(f"自检失败：base64.txt 期望 {expect} 条，实际 {got} 条")

    for fn in ("clash.yaml", "full_clash.yaml"):
        with open(os.path.join(outdir, fn), encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        proxies = (doc or {}).get("proxies") or []
        cnt = len(proxies)
        print(f"  自检 {fn}: {cnt} 个 proxy", flush=True)
        want = expect if fn == "clash.yaml" else expect_full
        if cnt == 0 or (want is not None and cnt != want):
            raise SystemExit(f"自检失败：{fn} 期望 {want if want is not None else '>0'} 个，实际 {cnt} 个")
        # 校验 DNS fallback-filter.ipcidr 全部为标准 CIDR（必须带 '/'）
        cidrs = (((doc or {}).get("dns") or {}).get("fallback-filter") or {}).get("ipcidr") or []
        for entry in cidrs:
            if not isinstance(entry, str) or "/" not in entry:
                raise SystemExit(f"自检失败：{fn} 中 dns.fallback-filter.ipcidr 项缺少掩码: {entry!r}")
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as e:
                raise SystemExit(f"自检失败：{fn} 中 dns.fallback-filter.ipcidr 非法: {e}")

    with open(os.path.join(outdir, "singbox.json"), encoding="utf-8") as f:
        sb_doc = json.load(f)
    sb_nodes = [o for o in sb_doc.get("outbounds", []) if o.get("type") not in ("selector", "urltest", "direct", "block")]
    print(f"  自检 singbox.json: {len(sb_nodes)} 个节点", flush=True)
    if len(sb_nodes) != expect:
        raise SystemExit(f"自检失败：singbox.json 期望 {expect} 个节点，实际 {len(sb_nodes)} 个")

    if shutil.which("sing-box"):
        r = subprocess.run(["sing-box", "check", "-c", os.path.join(outdir, "singbox.json")], capture_output=True)
        if r.returncode != 0:
            raise SystemExit("自检失败：singbox.json " + r.stderr.decode("utf-8", "ignore")[:500])
        print("  自检 singbox.json: check 通过", flush=True)


def write_outputs(
    top: list[dict],
    full: list[dict],
    stats: list[dict],
    outdir: str,
    repo: str,
    branch: str,
    started: float,
    healed: list[dict],
    verified_total: int | None = None,
) -> dict:
    os.makedirs(outdir, exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(started))

    def to_uris(seq: list[dict]) -> list[str]:
        return [u for i, r in enumerate(seq, 1) if (u := r["node"].to_uri(_node_label(i, r)))]

    top_uris = to_uris(top)
    full_uris = to_uris(full)

    asia_hits = sum(1 for r in top if r["asia_delay"] is not None)
    vantages = sorted({r["vantage"] for r in top})
    meta = {
        "updated_at": ts,
        "updated_unix": int(started),
        "nodes_in_subscription": len(top_uris),
        "nodes_measured_total": len(full),
        "nodes_verified_total": verified_total if verified_total is not None else len(full),
        "asia_measured_in_top": asia_hits,
        "asia_vantage_summary": " / ".join(vantages) if vantages else "US-Fallback",
        "sources_total": len(stats),
        "sources_live": sum(1 for s in stats if s["live"]),
        "top": [
            {
                "rank": i, "delay_ms": r["delay"], "asia_delay_ms": r["asia_delay"],
                "runner_delay_ms": r["runner_delay"], "vantage": r["vantage"],
                "country": r["country"], "proto": r["node"].proto,
                "server": r["node"].server, "port": r["node"].port, "name": r["node"].name,
            }
            for i, r in enumerate(top, 1)
        ],
        "sources": stats,
        "healed": healed,
        "links": {
            "clash": _links(repo, branch, "output/clash.yaml", "clash"),
            "base64": _links(repo, branch, "output/base64.txt", "base64"),
            "singbox": _links(repo, branch, "output/singbox.json", "singbox"),
            "full_clash": _links(repo, branch, "output/full_clash.yaml", "clash"),
        },
    }

    artifacts = {
        "clash.yaml": build_clash(top),
        "base64.txt": base64.b64encode("\n".join(top_uris).encode()).decode(),
        "singbox.json": json.dumps(build_singbox(top), ensure_ascii=False, indent=2),
        "plain.txt": "\n".join(top_uris) + "\n",
        "full_clash.yaml": build_clash(full),
        "full_base64.txt": base64.b64encode("\n".join(full_uris).encode()).decode(),
        "meta.json": json.dumps(meta, ensure_ascii=False, indent=2),
    }
    readme_text = render_readme(meta, top, stats)

    # 先写临时目录并完成全部自检，再原子替换正式输出，避免中途失败破坏旧订阅
    with tempfile.TemporaryDirectory(prefix=".stage-", dir=outdir) as stage:
        for name, text in artifacts.items():
            with open(os.path.join(stage, name), "w", encoding="utf-8") as f:
                f.write(text)
        validate(stage, len(top_uris), expect_full=len(full_uris))
        for name in artifacts:
            os.replace(os.path.join(stage, name), os.path.join(outdir, name))

    readme_path = os.path.join(outdir, "..", "README.md")
    readme_tmp = os.path.join(outdir, "..", ".README.md.tmp")
    with open(readme_tmp, "w", encoding="utf-8") as f:
        f.write(readme_text)
    os.replace(readme_tmp, readme_path)
    return meta


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--sources", default=os.path.join(here, "sources.json"))
    ap.add_argument("--out", default=os.path.join(here, "..", "output"))
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "hulibuld/free-nodes-daily"))
    ap.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", "main"))
    ap.add_argument("--top", type=int, default=73)
    ap.add_argument("--keep", type=int, default=300)
    ap.add_argument("--min-nodes", type=int, default=10)
    ap.add_argument("--asia-regions", default="CN,HK,JP,TW")
    ap.add_argument("--asia-max-targets", type=int, default=220)
    args = ap.parse_args()
    started = time.time()

    print("[1/7] 抓取源（first-wins + 自愈）...", flush=True)
    raw_nodes, stats, healed = S.collect(args.sources)
    print(f"  存活源 {sum(s['live'] for s in stats)}/{len(stats)}，原始节点 {len(raw_nodes)}", flush=True)

    print("[2/7] 去重...", flush=True)
    uniq = S.dedupe(raw_nodes)
    print(f"  去重后 {len(uniq)}", flush=True)

    print("[3/7] 协议感知预筛（跳过 UDP 协议）...", flush=True)
    alive_pre = P.prefilter(uniq)
    print(f"  预筛通过 {len(alive_pre)}", flush=True)

    print("[4/7] sing-box 初筛验活 (generate_204)...", flush=True)
    verified = P.verify_liveness(alive_pre, test_url=TEST_URL)
    print(f"  初筛验活通过 {len(verified)}", flush=True)
    if len(verified) < args.min_nodes:
        raise SystemExit(f"验活节点仅 {len(verified)} 个（低于下限 {args.min_nodes}），放弃更新以保留上一版")

    cr_verified = [(n, ms) for n, ms in verified if n.is_censorship_resistant]
    if len(cr_verified) >= args.min_nodes * 2:
        print(f"  抗封锁过滤（剔除裸 SS / 明文 VMess & VLESS / workers.dev & pages.dev）：保留 {len(cr_verified)}/{len(verified)}", flush=True)
        verified = cr_verified
    else:
        print(
            f"  抗封锁协议节点仅 {len(cr_verified)} 个（低于阈值 {args.min_nodes * 2}），回退保留全协议池 {len(verified)} 个",
            flush=True,
        )

    print("[5/7] sing-box 严格二次验活 (真实拉取 github.com/robots.txt)...", flush=True)
    cand_for_real = P.pick_candidate_nodes(verified, max_targets=args.asia_max_targets * 2)
    github_ok = P.verify_real_access(cand_for_real)
    if len(github_ok) >= args.min_nodes:
        print(f"  GitHub 真实可访问通过 {len(github_ok)}/{len(cand_for_real)}", flush=True)
        probe_pool = github_ok
    else:
        print(f"  GitHub 严格验活仅通过 {len(github_ok)}/{len(cand_for_real)}（低于下限 {args.min_nodes}），回退使用初筛池", flush=True)
        probe_pool = verified

    print(f"[6/7] 云端测速 ({args.asia_regions}) + 批量 GeoIP...", flush=True)
    regions = tuple(r.strip().upper() for r in args.asia_regions.split(",") if r.strip())
    target_hits = math.ceil(args.top * 1.25)
    asia_map = P.measure_asia_rtt(probe_pool, regions=regions, max_targets=args.asia_max_targets, target_hits=target_hits)
    geo_map = P.lookup_geoip([n for n, _ in probe_pool])

    records = []
    for n, r_ms in probe_pool:
        a_res = asia_map.get((n.server.lower(), n.port)) or asia_map.get((n.server, n.port))
        a_ms, vantage = a_res if a_res else (None, "US-Fallback")
        records.append({
            "node": n,
            "runner_delay": r_ms,
            "asia_delay": a_ms,
            "delay": a_ms if a_ms is not None else r_ms,
            "vantage": vantage,
            "country": geo_map.get(n.server.lower(), geo_map.get(n.server, "??")),
        })

    print("[7/7] 宁缺毋滥筛选（去除 US-Fallback 补位）+ 生成订阅...", flush=True)
    cn_records = [r for r in records if str(r.get("vantage") or "").startswith("CN-")]
    asia_records = [r for r in records if r["asia_delay"] is not None]
    if len(cn_records) >= args.min_nodes:
        print(f"  严格模式：仅保留 CN 大陆实测可达节点 {len(cn_records)} 条（彻底剔除 US-Fallback 补位）", flush=True)
        pool_for_top = cn_records
    elif len(asia_records) >= args.min_nodes:
        print(f"  亚洲实测模式：CN 命中 {len(cn_records)} 条，仅保留亚洲实测节点 {len(asia_records)} 条（不补 US-Fallback）", flush=True)
        pool_for_top = asia_records
    else:
        print(f"  警告：云端探针仅命中 {len(asia_records)} 条（低于下限 {args.min_nodes}），应急回退至 GitHub 验活池", flush=True)
        pool_for_top = records
    top = P.select_diverse(pool_for_top, top_n=args.top)
    if len(top) < args.min_nodes:
        raise SystemExit(f"精选节点仅 {len(top)} 个（低于下限 {args.min_nodes}），放弃更新以保留上一版")
    # 全量备份优先大陆实测可达，其次其余亚洲实测，再按延迟
    full = sorted(
        records,
        key=lambda r: (
            not str(r.get("vantage") or "").startswith("CN-"),
            r["asia_delay"] is None,
            r["delay"],
        ),
    )[: args.keep]
    meta = write_outputs(
        top, full, stats, args.out, args.repo, args.branch, started, healed,
        verified_total=len(verified),
    )
    print(
        f"完成：精选 {meta['nodes_in_subscription']} 个（亚洲实测 {meta['asia_measured_in_top']} 个），"
        f"全量 {len(full)} 个，用时 {time.time() - started:.1f}s",
        flush=True,
    )


if __name__ == "__main__":
    main()
