"""抓取全部源 -> 去重 -> TCP 预筛 -> sing-box 真实延迟测速 -> 输出排序结果。"""
import argparse
import asyncio
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error
import urllib.parse
from urllib.parse import urlencode
from concurrent.futures import ThreadPoolExecutor

import nodes as N
import convert as C
import resolve as R

UA = {"User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126 Safari/537.36"}


def fetch(url: str, timeout=25, retries=4) -> str:
    """拉取文本；网络抖动 / TLS EOF / 5xx 都重试。"""
    last = ""
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "ignore")
        except Exception as e:
            last = str(e)
            if attempt < retries - 1:
                time.sleep(1.2 * (attempt + 1))
    if last:
        print(f"    [warn] {url[:70]} 拉取失败: {last[:60]}", flush=True)
    return ""


def _pull(item, per_source_cap):
    s, u = item
    txt = fetch(u)
    if not txt:
        return s["name"], u, []
    return s["name"], u, N.extract(txt)[:per_source_cap]


def collect(sources_path: str, per_source_cap=3000):
    """并发拉所有源；写死的地址失效时自动去仓库里找当前订阅文件。

    返回 (节点列表, 每源统计, 自愈记录)。
    """
    cfg = json.load(open(sources_path))
    srcs = cfg["sources"]
    today = time.strftime("%Y%m%d", time.gmtime())
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")

    jobs = [(s, u.replace("{date}", today)) for s in srcs for u in s["urls"]]

    got = {}
    worked = {}
    with ThreadPoolExecutor(max_workers=10) as ex:
        for name, u, ns in ex.map(lambda it: _pull(it, per_source_cap), jobs):
            if ns:
                got.setdefault(name, []).extend(ns)
                worked.setdefault(name, []).append(u)

    # —— 自愈：整源零节点时，重新发现地址再试 ——
    healed = []
    dead = [s for s in srcs if not got.get(s["name"])]
    if dead:
        print(f"  [自愈] {len(dead)} 个源失效，尝试重新发现地址...", flush=True)

        def rediscover(s):
            try:
                cand = R.candidates(s, token)
            except Exception:
                cand = []
            return s["name"], cand[:8]

        with ThreadPoolExecutor(max_workers=6) as ex:
            cand_map = dict(ex.map(rediscover, dead))

        retry_jobs = [(s, u) for s in dead for u in cand_map.get(s["name"], [])]
        if retry_jobs:
            with ThreadPoolExecutor(max_workers=10) as ex:
                for name, u, ns in ex.map(lambda it: _pull(it, per_source_cap), retry_jobs):
                    # 只认真能给出至少 3 个节点的地址，避免把描述文件当订阅
                    if ns and len(ns) >= 3:
                        got.setdefault(name, []).extend(ns)
                        worked.setdefault(name, []).append(u)

        for s in dead:
            if got.get(s["name"]):
                healed.append({"repo": s["name"], "new_url": worked[s["name"]][0]})
                print(f"    [自愈成功] {s['name']} -> {worked[s['name']][0][:80]}", flush=True)

    all_nodes = []
    stats = []
    for s in srcs:
        ns = got.get(s["name"], [])
        stats.append({"repo": s["name"], "platform": s.get("platform"), "stars": s.get("stars", 0),
                      "live": bool(ns), "nodes": len(ns),
                      "urls_ok": worked.get(s["name"], [])})
        all_nodes.extend(ns)
    return all_nodes, stats, healed


def dedupe(ns):
    seen = {}
    for n in ns:
        k = N.fp(n)
        if k not in seen:
            seen[k] = n
    return list(seen.values())


async def tcp_ok(host, port, sem, timeout=2.5):
    async with sem:
        try:
            fut = asyncio.open_connection(host, port)
            r, w = await asyncio.wait_for(fut, timeout)
            w.close()
            try:
                await asyncio.wait_for(w.wait_closed(), 1)
            except Exception:
                pass
            return True
        except Exception:
            return False


def prefilter(ns, concurrency=400, timeout=2.5):
    """TCP 连通性预筛，砍掉大量死节点。"""
    async def main():
        sem = asyncio.Semaphore(concurrency)
        res = await asyncio.gather(*[tcp_ok(n["server"], n["port"], sem, timeout) for n in ns])
        return res
    ok = asyncio.run(main())
    return [n for n, live in zip(ns, ok) if live]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def build_config(ns, api_port, secret):
    outs = []
    tags = []
    for i, n in enumerate(ns):
        tag = f"n{i:05d}"
        o = C.singbox_outbound(n, tag)
        if o:
            outs.append(o)
            tags.append((tag, n))
    cfg = {
        "log": {"level": "error", "timestamp": False},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{api_port}", "secret": secret}},
        "outbounds": outs + [{"type": "direct", "tag": "direct"}],
    }
    return cfg, tags


def clash_delay(api_port, secret, tag, url, timeout_ms=4000):
    q = urlencode({"url": url, "timeout": timeout_ms})
    req = urllib.request.Request(f"http://127.0.0.1:{api_port}/proxies/{tag}/delay?{q}",
                                 headers={"Authorization": "Bearer " + secret})
    try:
        d = json.load(urllib.request.urlopen(req, timeout=timeout_ms / 1000 + 3))
        v = d.get("delay", -1)
        return v if isinstance(v, int) and v > 0 else None
    except Exception:
        return None


def _cfg_ok(subset, sb_bin, api_port, secret):
    """sing-box check 校验一组 outbound 是否全部合法。"""
    cfg, _ = build_config([n for _, n in subset], api_port, secret)
    for i, (tag, _) in enumerate(subset):
        cfg["outbounds"][i]["tag"] = tag
    fd, p = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, ensure_ascii=False)
    try:
        r = subprocess.run([sb_bin, "check", "-c", p], capture_output=True, timeout=60)
        return r.returncode == 0
    except Exception:
        return False
    finally:
        try:
            os.unlink(p)
        except Exception:
            pass


def prune_invalid(tags, sb_bin, api_port, secret):
    """剔除 sing-box 拒绝的 outbound（如不支持的参数组合），二分定位。"""
    if not tags:
        return tags
    if _cfg_ok(tags, sb_bin, api_port, secret):
        return tags
    mid = len(tags) // 2
    if mid == 0:
        return []
    left = prune_invalid(tags[:mid], sb_bin, api_port, secret)
    right = prune_invalid(tags[mid:], sb_bin, api_port, secret)
    return left + right


def measure(ns, sb_bin="sing-box", test_url="http://www.gstatic.com/generate_204",
            workers=48, per_node_timeout=4000):
    api_port = free_port()
    secret = "dsh" + str(random.randint(100000, 999999))
    cfg, tags = build_config(ns, api_port, secret)
    if not tags:
        return []
    tmp = tempfile.mkdtemp(prefix="sb-")
    cfgp = os.path.join(tmp, "config.json")
    json.dump(cfg, open(cfgp, "w"), ensure_ascii=False)
    tags = prune_invalid(tags, sb_bin, api_port, secret)
    chunk = 1200
    results = {}
    for start in range(0, len(tags), chunk):
        subset = tags[start:start + chunk]
        sub_cfg, _ = build_config([n for _, n in subset], api_port, secret)
        # tag 必须和 subset 内一致
        for i, (tag, n) in enumerate(subset):
            sub_cfg["outbounds"][i]["tag"] = tag
        json.dump(sub_cfg, open(cfgp, "w"), ensure_ascii=False)
        proc = subprocess.Popen([sb_bin, "run", "-c", cfgp], stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE)
        # 等 API 就绪
        for _ in range(80):
            try:
                rq = urllib.request.Request(f"http://127.0.0.1:{api_port}/version",
                                            headers={"Authorization": "Bearer " + secret})
                urllib.request.urlopen(rq, timeout=1)
                break
            except Exception:
                if proc.poll() is not None:
                    break
                time.sleep(0.25)
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", "ignore")[:800]
            raise SystemExit("sing-box 启动失败: " + err)

        def job(item):
            tag, n = item
            return tag, clash_delay(api_port, secret, tag, test_url, per_node_timeout)

        with ThreadPoolExecutor(max_workers=workers) as ex:
            for tag, delay in ex.map(job, subset):
                if delay:
                    results[tag] = delay
        proc.terminate()
        try:
            proc.wait(10)
        except Exception:
            proc.kill()
        print(f"  测速进度 {start + len(subset)}/{len(tags)}  已存活 {len(results)}", flush=True)

    out = []
    for tag, n in tags:
        if tag in results:
            n = dict(n)
            n["delay"] = results[tag]
            out.append(n)
    out.sort(key=lambda x: x["delay"])
    return out