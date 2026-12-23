"""两阶段全云端测速与筛选：
Stage 0: 协议感知预筛（跳过 UDP 协议 Hysteria2/TUIC，避免误杀）
Stage 1: sing-box 端到端协议验活（generate_204）
Stage 2: 亚洲云端测速点（JP/HK/TW）真实网络延迟测量（自定义亚洲探针 -> Globalping API -> 优雅降级）
Stage 3: 地区标注与网段 / 凭据 / 主机多样性 Top-N 筛选
"""
from __future__ import annotations

import asyncio
import gzip
import http.client
import json
import os
import random
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse as up
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from node import Node

UA_BOT = "free-nodes-daily/2.0 (+https://github.com/hulibuld/free-nodes-daily)"
GP_BASE = "https://api.globalping.io/v1"

# 从节点备注中提取常见地区标签的轻量兜底映射
_REGION_HINTS: tuple[tuple[str, str], ...] = (
    ("HK", r"🇭🇰|\bHK\b|香港|Hong\s*Kong"),
    ("TW", r"🇹🇼|\bTW\b|台湾|台灣|Taiwan"),
    ("JP", r"🇯🇵|\bJP\b|日本|东京|大阪|Tokyo|Osaka|Japan"),
    ("SG", r"🇸🇬|\bSG\b|新加坡|狮城|Singapore"),
    ("KR", r"🇰🇷|\bKR\b|韩国|韓國|首尔|Korea|Seoul"),
    ("US", r"🇺🇸|\bUS\b|美国|美國|United\s*States|Dallas|Los\s*Angeles|Seattle|San\s*Jose"),
    ("GB", r"🇬🇧|\bUK\b|\bGB\b|英国|英國|London"),
    ("DE", r"🇩🇪|\bDE\b|德国|德國|Frankfurt|Germany"),
    ("NL", r"🇳🇱|\bNL\b|荷兰|荷蘭|Amsterdam|Netherlands"),
    ("FR", r"🇫🇷|\bFR\b|法国|法國|Paris|France"),
    ("CA", r"🇨🇦|\bCA\b|加拿大|Canada"),
    ("AU", r"🇦🇺|\bAU\b|澳大利亚|澳洲|Australia"),
    ("RU", r"🇷🇺|\bRU\b|俄罗斯|俄羅斯|Russia"),
)


# ---------- Stage 0: 协议感知的预筛 ----------

async def _tcp_ok(host: str, port: int, sem: asyncio.Semaphore, timeout: float) -> bool:
    async with sem:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            w.close()
            try:
                await asyncio.wait_for(w.wait_closed(), 0.5)
            except Exception:
                pass
            return True
        except Exception:
            return False


def prefilter(nodes: list[Node], concurrency: int = 350, timeout: float = 2.5) -> list[Node]:
    """仅对 TCP 协议做端口连通性预筛；Hysteria2/TUIC 等纯 UDP 协议直接放行进 sing-box 实测。"""
    tcp_nodes = [n for n in nodes if not n.is_udp]
    udp_nodes = [n for n in nodes if n.is_udp]

    async def _run():
        sem = asyncio.Semaphore(concurrency)
        return await asyncio.gather(*(_tcp_ok(n.server, n.port, sem, timeout) for n in tcp_nodes))

    flags = asyncio.run(_run()) if tcp_nodes else []
    alive_tcp = [n for n, ok in zip(tcp_nodes, flags) if ok]
    return alive_tcp + udp_nodes


# ---------- Stage 1: sing-box 端到端协议验活 ----------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sb_cfg(pairs: list[tuple[str, Node]], api_port: int, secret: str) -> dict:
    outs = [o for tag, n in pairs if (o := n.to_singbox(tag))]
    return {
        "log": {"level": "error", "timestamp": False},
        "experimental": {"clash_api": {"external_controller": f"127.0.0.1:{api_port}", "secret": secret}},
        "outbounds": outs + [{"type": "direct", "tag": "direct"}],
    }


def _cfg_valid(pairs: list[tuple[str, Node]], sb_bin: str, api_port: int, secret: str, tmpdir: str) -> bool:
    p = os.path.join(tmpdir, f"chk-{random.randint(10000, 99999)}.json")
    try:
        with open(p, "w", encoding="utf-8") as f:
            json.dump(_sb_cfg(pairs, api_port, secret), f, ensure_ascii=False)
        return subprocess.run([sb_bin, "check", "-c", p], capture_output=True, timeout=45).returncode == 0
    except Exception:
        return False
    finally:
        if os.path.exists(p):
            os.unlink(p)


def _prune_invalid(pairs: list[tuple[str, Node]], sb_bin: str, api_port: int, secret: str, tmpdir: str) -> list[tuple[str, Node]]:
    if not pairs or _cfg_valid(pairs, sb_bin, api_port, secret, tmpdir):
        return pairs
    mid = len(pairs) // 2
    if mid == 0:
        return []
    return (
        _prune_invalid(pairs[:mid], sb_bin, api_port, secret, tmpdir)
        + _prune_invalid(pairs[mid:], sb_bin, api_port, secret, tmpdir)
    )


def _local_clash_get(api_port: int, secret: str, path: str, timeout: float) -> dict | None:
    """直连本机 Clash API，不受环境变量 HTTP_PROXY 干扰。"""
    conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Authorization": f"Bearer {secret}"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status == 200:
            return json.loads(body.decode("utf-8", "ignore"))
        return None
    except Exception:
        return None
    finally:
        conn.close()


def _clash_delay(api_port: int, secret: str, tag: str, url: str, timeout_ms: int) -> int | None:
    q = up.urlencode({"url": url, "timeout": timeout_ms})
    data = _local_clash_get(api_port, secret, f"/proxies/{tag}/delay?{q}", timeout=timeout_ms / 1000 + 3)
    if not isinstance(data, dict):
        return None
    v = data.get("delay", -1)
    return v if isinstance(v, int) and v > 0 else None


def verify_liveness(
    nodes: list[Node],
    sb_bin: str = "sing-box",
    test_url: str = "https://www.gstatic.com/generate_204",
    workers: int = 48,
    timeout_ms: int = 4000,
) -> list[tuple[Node, int]]:
    """通过 sing-box 真实发起 generate_204 请求验证协议可用性，返回 (Node, runner_delay_ms)。"""
    pairs = [(f"n{i:05d}", n) for i, n in enumerate(nodes) if n.to_singbox(f"n{i:05d}")]
    if not pairs:
        return []

    api_port = _free_port()
    secret = f"fnd{random.randint(100000, 999999)}"
    results: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="sb-") as tmp:
        pairs = _prune_invalid(pairs, sb_bin, api_port, secret, tmp)
        cfgp = os.path.join(tmp, "config.json")
        chunk = 1000
        for start in range(0, len(pairs), chunk):
            sub = pairs[start:start + chunk]
            with open(cfgp, "w", encoding="utf-8") as f:
                json.dump(_sb_cfg(sub, api_port, secret), f, ensure_ascii=False)
            proc = subprocess.Popen([sb_bin, "run", "-c", cfgp], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                for _ in range(60):
                    if proc.poll() is not None:
                        break
                    if _local_clash_get(api_port, secret, "/version", timeout=1.0) is not None:
                        break
                    time.sleep(0.25)
                if proc.poll() is not None:
                    err = proc.stderr.read().decode("utf-8", "ignore")[:600]
                    raise SystemExit(f"sing-box 启动失败: {err}")

                with ThreadPoolExecutor(max_workers=workers) as ex:
                    for tag, ms in ex.map(lambda it: (it[0], _clash_delay(api_port, secret, it[0], test_url, timeout_ms)), sub):
                        if ms:
                            results[tag] = ms
            finally:
                proc.terminate()
                try:
                    proc.wait(8)
                except Exception:
                    proc.kill()
            print(f"  sing-box 验活进度 {start + len(sub)}/{len(pairs)}，已存活 {len(results)}", flush=True)

    alive = [(n, results[tag]) for tag, n in pairs if tag in results]
    alive.sort(key=lambda x: x[1])
    return alive


# ---------- Stage 2: 亚洲云端延迟测量（JP / HK / TW） ----------

def _json_req(url: str, payload: dict | list | None = None, headers: dict[str, str] | None = None, timeout: int = 15):
    hdrs = {"User-Agent": UA_BOT, "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            if r.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)
            return json.loads(raw.decode("utf-8", "ignore"))
    except Exception:
        return None


def _probe_via_custom_asia(targets: list[tuple[str, int, bool]], probe_url: str) -> dict[tuple[str, int], tuple[int, str]]:
    """可选：通过部署在亚洲（如 Vercel hnd1 东京 / hkg1 香港）的轻量探针一次批量测 TCP RTT。"""
    tcp_targets = [{"host": h, "port": p} for h, p, is_udp in targets if not is_udp]
    if not tcp_targets:
        return {}
    token = os.environ.get("ASIA_PROBE_TOKEN", "").strip()
    hdrs = {"Authorization": f"Bearer {token}"} if token else {}
    res = _json_req(probe_url, payload={"targets": tcp_targets, "timeout_ms": 2500}, headers=hdrs, timeout=45)
    if not isinstance(res, dict) or not isinstance(res.get("results"), dict):
        return {}
    region = str(res.get("region") or "ASIA").upper()
    out: dict[tuple[str, int], tuple[int, str]] = {}
    for k, v in res["results"].items():
        if isinstance(v, (int, float)) and v > 0 and ":" in k:
            host, _, ps = k.rpartition(":")
            try:
                out[(host, int(ps))] = (max(1, round(v)), f"{region}-TCP")
            except ValueError:
                pass
    return out


class Quota:
    """Globalping 请求计数：一个目标可能用掉 TCP+ICMP 两次，必须按真实消耗扣额度。"""

    def __init__(self, remaining: int) -> None:
        self.left = max(0, remaining)

    def take(self) -> bool:
        if self.left <= 0:
            return False
        self.left -= 1
        return True


def _gp_single(
    host: str, port: int, is_udp: bool, regions: tuple[str, ...],
    hdrs: dict[str, str], quota: Quota | None = None,
) -> tuple[int, str] | None:
    """用 Globalping 从亚洲点位测单个目标；一次请求同时下发给 JP/HK/TW，取最快探针结果。

    TCP 被防火墙屏蔽时回退 ICMP 探测机房存活，但每个协议各消耗 1 次配额，
    所以必须通过 quota 计数，额度用尽立刻停手，避免请求被 429 静默丢弃。
    """
    protos = ("ICMP",) if is_udp else ("TCP", "ICMP")
    for proto in protos:
        if quota is not None and not quota.take():
            return None
        opts: dict = {"protocol": proto, "packets": 3}
        if proto == "TCP":
            opts["port"] = port
        created = _json_req(
            f"{GP_BASE}/measurements",
            payload={
                "target": host, "type": "ping",
                "locations": [{"country": cc, "limit": 1} for cc in regions],
                "measurementOptions": opts,
            },
            headers=hdrs, timeout=15,
        )
        if not isinstance(created, dict) or not created.get("id"):
            continue
        mid = created["id"]
        for _ in range(12):
            time.sleep(1.2)
            polled = _json_req(f"{GP_BASE}/measurements/{mid}", headers=hdrs, timeout=10)
            if not isinstance(polled, dict):
                break
            if polled.get("status") == "in-progress":
                continue
            best: tuple[int, str] | None = None
            for item in polled.get("results") or []:
                stats = (item.get("result") or {}).get("stats") or {}
                avg = stats.get("avg")
                if not isinstance(avg, (int, float)) or avg <= 0:
                    continue
                probe_cc = (item.get("probe") or {}).get("country") or "?"
                cand = (max(1, round(avg)), f"{probe_cc}-{proto}")
                if best is None or cand[0] < best[0]:
                    best = cand
            if best:
                return best
            break
    return None


ASIA_HINT_RE = re.compile(r"🇭🇰|🇹🇼|🇯🇵|🇸🇬|🇰🇷|\bHK\b|\bTW\b|\bJP\b|\bSG\b|\bKR\b|香港|台湾|台灣|日本|新加坡|韩国|韓國|Tokyo|Osaka|Hong\s*Kong|Taipei|Singapore|Seoul", re.IGNORECASE)


def _pick_targets(alive: list[tuple[Node, int]], max_targets: int) -> list[tuple[str, int, bool]]:
    """挑选送去亚洲测速的目标。

    alive 是按美国 runner 延迟升序排的，直接截断只会得到「美国最快的 N 个」，
    那批几乎全是美国节点，拿去问东京探针等于白测。所以按优先级重排：
      1) 备注里带亚洲地区线索（日本/香港/台湾/新加坡/韩国）的节点优先；
      2) 其余按 /24 网段轮转取样，保证覆盖广而不是堆在少数机房；
      3) 每组内部仍按 runner 延迟升序。
    """
    seen_key: set[tuple[str, int]] = set()
    hinted: list[tuple[Node, int]] = []
    rest: list[tuple[Node, int]] = []
    for n, ms in alive:
        key = (n.server, n.port)
        if key in seen_key:
            continue
        seen_key.add(key)
        (hinted if ASIA_HINT_RE.search(n.name or "") else rest).append((n, ms))

    # 按网段分桶轮转，避免单一机房霸占名额
    buckets: dict[str, list[tuple[Node, int]]] = {}
    for n, ms in rest:
        buckets.setdefault(n.subnet_key, []).append((n, ms))
    order = sorted(buckets.values(), key=lambda b: b[0][1])
    rotated: list[tuple[Node, int]] = []
    idx = 0
    while len(rotated) < len(rest):
        for b in order:
            if idx < len(b):
                rotated.append(b[idx])
        idx += 1
        if idx > 500:
            break

    picked: list[tuple[str, int, bool]] = []
    for n, _ in hinted + rotated:
        picked.append((n.server, n.port, n.is_udp))
        if len(picked) >= max_targets:
            break
    return picked


def measure_asia_rtt(
    alive: list[tuple[Node, int]],
    regions: tuple[str, ...] = ("JP", "HK", "TW"),
    max_targets: int = 200,
) -> dict[tuple[str, int], tuple[int, str]]:
    """对存活节点按 (server, port) 去重后，从亚洲点位（JP/HK/TW）实测网络 RTT。"""
    uniq_targets = _pick_targets(alive, max_targets)

    measured: dict[tuple[str, int], tuple[int, str]] = {}

    # 1. 可选自定义亚洲探针（如免费 Vercel hnd1/hkg1 函数，单次请求测完所有 TCP 目标）
    if probe_url := os.environ.get("ASIA_PROBE_URL", "").strip():
        print(f"  [亚洲测速] 调用自定义亚洲探针 ({len(uniq_targets)} 个目标)...", flush=True)
        measured.update(_probe_via_custom_asia(uniq_targets, probe_url))
        print(f"  [亚洲测速] 自定义探针命中 {len(measured)}/{len(uniq_targets)}", flush=True)

    # 2. Globalping API（零配置默认云端亚洲探针 JP/HK/TW，配 GLOBALPING_TOKEN 可提额至 500/h）
    remaining_targets = [t for t in uniq_targets if (t[0], t[1]) not in measured]
    if remaining_targets:
        gp_hdrs: dict[str, str] = {}
        if tok := os.environ.get("GLOBALPING_TOKEN", "").strip():
            gp_hdrs["Authorization"] = f"Bearer {tok}"
        lim = _json_req(f"{GP_BASE}/limits", headers=gp_hdrs, timeout=10)
        rem = (((lim or {}).get("rateLimit") or {}).get("measurements") or {}).get("create", {}).get("remaining", 0)
        # 一个目标最多消耗 2 次（TCP + ICMP 回退），按最坏情况估算可测目标数
        quota = Quota(rem - 5)
        budget = min(len(remaining_targets), quota.left)
        if budget > 0:
            print(
                f"  [亚洲测速] Globalping ({'/'.join(regions)}) 测速 {budget} 个目标"
                f"（剩余配额 {rem}，TCP+ICMP 回退最多再耗一倍）...",
                flush=True,
            )
            batch = remaining_targets[:budget]
            with ThreadPoolExecutor(max_workers=6) as ex:
                for (h, p, _), res in zip(
                    batch,
                    ex.map(lambda t: _gp_single(t[0], t[1], t[2], regions, gp_hdrs, quota), batch),
                ):
                    if res:
                        measured[(h, p)] = res
            print(
                f"  [亚洲测速] Globalping 命中 {len(measured)}/{len(uniq_targets)}，剩余配额 {quota.left}",
                flush=True,
            )
        else:
            print(f"  [亚洲测速] Globalping 配额不足（remaining={rem}），未命中节点将优雅降级", flush=True)

    return measured


# ---------- Stage 3: 地区标注与多样性 Top-N 选取 ----------

def infer_country(node: Node) -> str:
    """从节点备注提取标准两位国家码（可选搭配外部 GeoIP 覆盖）。"""
    text = node.name or ""
    for cc, pat in _REGION_HINTS:
        if re.search(pat, text, re.IGNORECASE):
            return cc
    return "??"


def lookup_geoip(nodes: list[Node]) -> dict[str, str]:
    """优先使用可选环境变量 GEOIP_BATCH_URL 查真实 IP 归属，否则回退到备注推断。"""
    geo_map = {n.server: infer_country(n) for n in nodes}
    batch_url = os.environ.get("GEOIP_BATCH_URL", "").strip()
    if not batch_url:
        return geo_map

    uniq_hosts = list(dict.fromkeys(n.server for n in nodes))
    ips = []
    host_ip: dict[str, str] = {}
    for h in uniq_hosts:
        try:
            ip = socket.gethostbyname(h)
            host_ip[h] = ip
            ips.append(ip)
        except Exception:
            pass
    ips = list(dict.fromkeys(ips))
    ip_cc: dict[str, str] = {}
    for i in range(0, len(ips), 100):
        res = _json_req(batch_url, payload=ips[i:i + 100], timeout=15)
        if isinstance(res, list):
            for item in res:
                if item.get("status") == "success" and item.get("countryCode"):
                    ip_cc[item["query"]] = item["countryCode"]
    for h, ip in host_ip.items():
        if ip in ip_cc:
            geo_map[h] = ip_cc[ip]
    return geo_map


def country_flag(cc: str) -> str:
    if len(cc) != 2 or not cc.isalpha():
        return "🌐"
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in cc.upper())


def select_diverse(
    records: list[dict],
    top_n: int = 20,
    max_per_host: int = 1,
    max_per_subnet: int = 2,
    max_per_cred: int = 2,
) -> list[dict]:
    """按亚洲实测延迟升序，强制分散主机、/24 网段与共享凭据，杜绝单池霸榜。"""
    ordered = sorted(
        records,
        key=lambda r: (r["asia_delay"] is None, r["asia_delay"] if r["asia_delay"] is not None else r["runner_delay"]),
    )
    picked: list[dict] = []
    picked_ids: set[int] = set()
    host_cnt: Counter[str] = Counter()
    sub_cnt: Counter[str] = Counter()
    cred_cnt: Counter[str] = Counter()

    # Pass 1: 严格多样性约束
    for idx, r in enumerate(ordered):
        if len(picked) >= top_n:
            break
        n: Node = r["node"]
        if host_cnt[n.server] >= max_per_host:
            continue
        if sub_cnt[n.subnet_key] >= max_per_subnet:
            continue
        if n.cred_key and cred_cnt[n.cred_key] >= max_per_cred:
            continue
        picked.append(r)
        picked_ids.add(idx)
        host_cnt[n.server] += 1
        sub_cnt[n.subnet_key] += 1
        if n.cred_key:
            cred_cnt[n.cred_key] += 1

    # Pass 2: 若严格约束下不足 top_n，放宽网段/凭据限制但仍保持每主机最多 1 条
    if len(picked) < top_n:
        for idx, r in enumerate(ordered):
            if len(picked) >= top_n:
                break
            if idx in picked_ids or host_cnt[r["node"].server] >= max_per_host:
                continue
            picked.append(r)
            host_cnt[r["node"].server] += 1

    return picked
