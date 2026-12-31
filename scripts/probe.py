"""两阶段全云端测速与筛选：
Stage 0: 协议感知预筛（跳过 UDP 协议 Hysteria2/TUIC，避免误杀）
Stage 1: sing-box 端到端协议验活（generate_204）
Stage 2: 中国大陆及亚洲云端测速点（CN/HK/JP/TW）真实网络延迟测量（优先 CN 过滤被墙 IP）
Stage 3: 地区标注与网段 / 凭据 / 主机多样性 Top-N 筛选
"""
from __future__ import annotations

import asyncio
import base64
import gzip
import http.client
import ipaddress
import json
import os
import random
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse as up
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from node import Node

UA_BOT = "free-nodes-daily/2.0 (+https://github.com/hulibuld/free-nodes-daily)"
GP_BASE = "https://api.globalping.io/v1"
CUSTOM_ASIA_BATCH_LIMIT = 200

# 从节点备注中提取常见地区标签的轻量兜底映射
_REGION_HINTS: tuple[tuple[str, str], ...] = (
    ("HK", r"🇭🇰|(?:^|[^A-Za-z])HK(?:[^A-Za-z]|$)|香港|Hong\s*Kong"),
    ("TW", r"🇹🇼|(?:^|[^A-Za-z])TW(?:[^A-Za-z]|$)|台湾|台灣|Taiwan|Taipei"),
    ("JP", r"🇯🇵|(?:^|[^A-Za-z])JP(?:[^A-Za-z]|$)|日本|东京|東京|大阪|Tokyo|Osaka|Japan"),
    ("SG", r"🇸🇬|(?:^|[^A-Za-z])SG(?:[^A-Za-z]|$)|新加坡|狮城|獅城|Singapore"),
    ("KR", r"🇰🇷|(?:^|[^A-Za-z])KR(?:[^A-Za-z]|$)|韩国|韓國|首尔|首爾|Korea|Seoul"),
    ("MY", r"🇲🇾|(?:^|[^A-Za-z])MY(?:[^A-Za-z]|$)|马来|馬來|Malaysia"),
    ("VN", r"🇻🇳|(?:^|[^A-Za-z])VN(?:[^A-Za-z]|$)|越南|Vietnam"),
    ("TH", r"🇹🇭|(?:^|[^A-Za-z])TH(?:[^A-Za-z]|$)|泰国|泰國|Thailand"),
    ("US", r"🇺🇸|(?:^|[^A-Za-z])US(?:[^A-Za-z]|$)|美国|美國|United\s*States|Dallas|Los\s*Angeles|Seattle|San\s*Jose"),
    ("GB", r"🇬🇧|\bUK\b|\bGB\b|英国|英國|London"),
    ("DE", r"🇩🇪|\bDE\b|德国|德國|Frankfurt|Germany"),
    ("NL", r"🇳🇱|\bNL\b|荷兰|荷蘭|Amsterdam|Netherlands"),
    ("FR", r"🇫🇷|\bFR\b|法国|法國|Paris|France"),
    ("CA", r"🇨🇦|\bCA\b|加拿大|Canada"),
    ("AU", r"🇦🇺|\bAU\b|澳大利亚|澳洲|Australia"),
    ("RU", r"🇷🇺|\bRU\b|俄罗斯|俄羅斯|Russia"),
)

ASIA_HINT_RE = re.compile(
    r"🇭🇰|🇹🇼|🇯🇵|🇸🇬|🇰🇷|🇲🇴|🇲🇾|🇹🇭|🇻🇳|🇵🇭|🇮🇳|"
    r"(?:^|[^A-Za-z])(?:HK|TW|JP|SG|KR|MO|MY|TH|VN|PH|IN)(?:[^A-Za-z]|$)|"
    r"香港|台湾|台灣|日本|东京|東京|大阪|埼玉|新加坡|狮城|獅城|韩国|韓國|首尔|首爾|澳门|澳門|"
    r"马来|馬來|泰国|泰國|越南|菲律宾|菲律賓|印度|亚洲|亞洲|亚太|亞太|"
    r"Hong\s*Kong|Taiwan|Taipei|Japan|Tokyo|Osaka|Saitama|Singapore|Korea|Seoul|Macau|Malaysia|Thailand|Vietnam|Asia|APAC",
    re.IGNORECASE,
)
ASIA_HOST_RE = re.compile(
    r"(?:\.(?:jp|hk|tw|sg|kr|mo|my|th|vn)$|"
    r"(?:^|[.-])(?:jp|hkg|hk|tpe|tw|sgp|sg|sin|nrt|hnd|kix|icn|tokyo|osaka|hongkong|singapore|taipei|seoul)\d*(?:[.-]|$))",
    re.IGNORECASE,
)


def _has_asia_hint(n: Node) -> bool:
    if ASIA_HINT_RE.search(n.name or ""):
        return True
    for h in (n.server, n.sni, n.host):
        if h and ASIA_HOST_RE.search(h):
            return True
    return False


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

    secret = secrets.token_urlsafe(16)
    results: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="sb-") as tmp:
        pairs = _prune_invalid(pairs, sb_bin, 19090, secret, tmp)
        cfgp = os.path.join(tmp, "config.json")
        errp = os.path.join(tmp, "sing-box.stderr.log")
        chunk = 1000
        for start in range(0, len(pairs), chunk):
            sub = pairs[start:start + chunk]
            api_port = _free_port()
            with open(cfgp, "w", encoding="utf-8") as f:
                json.dump(_sb_cfg(sub, api_port, secret), f, ensure_ascii=False)
            with open(errp, "wb") as errf:
                proc = subprocess.Popen([sb_bin, "run", "-c", cfgp], stdout=subprocess.DEVNULL, stderr=errf)
                try:
                    ready = False
                    for _ in range(60):
                        if proc.poll() is not None:
                            break
                        if _local_clash_get(api_port, secret, "/version", timeout=1.0) is not None:
                            ready = True
                            break
                        time.sleep(0.25)
                    if not ready:
                        errf.flush()
                        try:
                            with open(errp, "rb") as rf:
                                err = rf.read(600).decode("utf-8", "ignore")
                        except OSError:
                            err = ""
                        reason = "启动退出" if proc.poll() is not None else "启动超时未就绪"
                        raise SystemExit(f"sing-box {reason}: {err}")

                    with ThreadPoolExecutor(max_workers=workers) as ex:
                        for tag, ms in ex.map(lambda it: (it[0], _clash_delay(api_port, secret, it[0], test_url, timeout_ms)), sub):
                            if ms:
                                results[tag] = ms
                finally:
                    proc.terminate()
                    try:
                        proc.wait(8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(5)
                        except subprocess.TimeoutExpired:
                            pass
            print(f"  sing-box 验活进度 {start + len(sub)}/{len(pairs)}，已存活 {len(results)}", flush=True)

    alive = [(n, results[tag]) for tag, n in pairs if tag in results]
    alive.sort(key=lambda x: x[1])
    return alive


def _sb_http_verify_cfg(pairs: list[tuple[str, Node]], proxy_port: int, secret: str) -> dict:
    outs = [o for tag, n in pairs if (o := n.to_singbox(tag))]
    users = [{"username": tag, "password": secret} for tag, _ in pairs]
    rules = [
        {"inbound": ["http-in"], "auth_user": [tag], "action": "route", "outbound": tag}
        for tag, _ in pairs
    ]
    return {
        "log": {"level": "error", "timestamp": False},
        "inbounds": [{
            "type": "http",
            "tag": "http-in",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": users,
        }],
        "outbounds": outs + [{"type": "direct", "tag": "direct"}],
        "route": {"rules": rules, "final": "direct"},
    }


def _http_proxy_fetch_ms(
    proxy_port: int,
    username: str,
    password: str,
    host: str,
    path: str,
    expect_bytes: bytes,
    timeout: float,
) -> int | None:
    """通过本机 sing-box HTTP 代理发起真实 HTTPS 请求并校验 HTTP 200 与真实正文。"""
    auth = base64.b64encode(f"{username}:{password}".encode()).decode()
    conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=timeout)
    t0 = time.monotonic()
    try:
        conn.set_tunnel(host, 443, headers={"Proxy-Authorization": f"Basic {auth}"})
        conn.request("GET", path, headers={"Host": host, "User-Agent": UA_BOT, "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        body = resp.read(4096)
        if len(body) < 100 or (expect_bytes and expect_bytes not in body):
            return None
        return max(1, round((time.monotonic() - t0) * 1000))
    except Exception:
        return None
    finally:
        conn.close()


def verify_real_access(
    alive: list[tuple[Node, int]],
    sb_bin: str = "sing-box",
    host: str = "github.com",
    path: str = "/robots.txt",
    expect_bytes: bytes = b"User-agent",
    workers: int = 24,
    timeout: float = 6.0,
) -> list[tuple[Node, int]]:
    """严格二次验活：通过 sing-box 真实拉取 https://github.com/robots.txt，剔除只能过 204 但打不开 GitHub 的半残出口。"""
    pairs = [(f"r{i:05d}", n) for i, (n, _) in enumerate(alive) if n.to_singbox(f"r{i:05d}")]
    if not pairs:
        return []

    secret = secrets.token_urlsafe(16)
    results: dict[str, int] = {}

    with tempfile.TemporaryDirectory(prefix="sb-real-") as tmp:
        cfgp = os.path.join(tmp, "config.json")
        errp = os.path.join(tmp, "sing-box-real.stderr.log")
        chunk = 250
        for start in range(0, len(pairs), chunk):
            sub = pairs[start:start + chunk]
            proxy_port = _free_port()
            with open(cfgp, "w", encoding="utf-8") as f:
                json.dump(_sb_http_verify_cfg(sub, proxy_port, secret), f, ensure_ascii=False)
            if subprocess.run([sb_bin, "check", "-c", cfgp], capture_output=True, timeout=45).returncode != 0:
                sub = _prune_invalid(sub, sb_bin, 19091, secret, tmp)
                if not sub:
                    continue
                with open(cfgp, "w", encoding="utf-8") as f:
                    json.dump(_sb_http_verify_cfg(sub, proxy_port, secret), f, ensure_ascii=False)
            with open(errp, "wb") as errf:
                proc = subprocess.Popen([sb_bin, "run", "-c", cfgp], stdout=subprocess.DEVNULL, stderr=errf)
                try:
                    ready = False
                    for _ in range(60):
                        if proc.poll() is not None:
                            break
                        try:
                            with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.5):
                                ready = True
                                break
                        except OSError:
                            time.sleep(0.25)
                    if not ready:
                        print("  [严格验活] sing-box HTTP 代理启动失败，跳过本批", flush=True)
                        continue
                    with ThreadPoolExecutor(max_workers=workers) as ex:
                        for tag, ms in ex.map(
                            lambda it: (
                                it[0],
                                _http_proxy_fetch_ms(proxy_port, it[0], secret, host, path, expect_bytes, timeout),
                            ),
                            sub,
                        ):
                            if ms:
                                results[tag] = ms
                finally:
                    proc.terminate()
                    try:
                        proc.wait(8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        try:
                            proc.wait(5)
                        except subprocess.TimeoutExpired:
                            pass
            print(f"  [严格验活 github.com] 进度 {start + len(sub)}/{len(pairs)}，通过 {len(results)}", flush=True)

    passed = [(n, results[tag]) for tag, n in pairs if tag in results]
    passed.sort(key=lambda x: x[1])
    return passed


# ---------- Stage 2: 亚洲云端延迟测量（JP / HK / TW） ----------

def _json_req_status(
    url: str,
    payload: dict | list | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 15,
) -> tuple[int, object | None]:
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
            if "gzip" in (r.headers.get("Content-Encoding") or "").lower():
                raw = gzip.decompress(raw)
            return r.status, json.loads(raw.decode("utf-8", "ignore"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return 0, None


def _json_req(url: str, payload: dict | list | None = None, headers: dict[str, str] | None = None, timeout: int = 15):
    _, body = _json_req_status(url, payload=payload, headers=headers, timeout=timeout)
    return body


def _probe_via_custom_asia(targets: list[tuple[str, int, bool]], probe_url: str) -> dict[tuple[str, int], tuple[int, str]]:
    """可选：通过部署在亚洲（如 Vercel hnd1 东京 / hkg1 香港）的轻量探针分批测 TCP RTT。"""
    tcp_targets = [{"host": h, "port": p} for h, p, is_udp in targets if not is_udp]
    if not tcp_targets:
        return {}
    token = os.environ.get("ASIA_PROBE_TOKEN", "").strip()
    hdrs = {"Authorization": f"Bearer {token}"} if token else {}
    out: dict[tuple[str, int], tuple[int, str]] = {}
    for i in range(0, len(tcp_targets), CUSTOM_ASIA_BATCH_LIMIT):
        chunk = tcp_targets[i:i + CUSTOM_ASIA_BATCH_LIMIT]
        status, res = _json_req_status(
            probe_url, payload={"targets": chunk, "timeout_ms": 2500}, headers=hdrs, timeout=45
        )
        if not isinstance(res, dict) or not isinstance(res.get("results"), dict):
            print(f"  [亚洲测速] 自定义探针批次失败 (status={status})", flush=True)
            continue
        region = str(res.get("region") or "ASIA").upper()
        for k, v in res["results"].items():
            if isinstance(v, (int, float)) and v > 0 and ":" in k:
                host, _, ps = k.rpartition(":")
                try:
                    out[(host.lower(), int(ps))] = (max(1, round(v)), f"{region}-TCP")
                except ValueError:
                    pass
    return out


class _ProbeState:
    """线程安全的 Globalping 配额、限流熔断与达标早停控制。"""

    def __init__(self, remaining: int, target_hits: int) -> None:
        self._lock = threading.Lock()
        self.left = max(0, remaining)
        self.hits = 0
        self.target_hits = target_hits
        self.done = threading.Event()
        if self.left == 0 or self.target_hits <= 0:
            self.done.set()

    def take(self, cost: int = 1) -> bool:
        with self._lock:
            if self.done.is_set() or self.left < cost:
                self.done.set()
                return False
            self.left -= cost
            return True

    def trip_rate_limit(self) -> None:
        with self._lock:
            self.left = 0
            self.done.set()

    def record_hit(self) -> None:
        with self._lock:
            self.hits += 1
            if self.hits >= self.target_hits:
                self.done.set()


def _gp_single(
    host: str, port: int, is_udp: bool, regions: tuple[str, ...],
    hdrs: dict[str, str], state: _ProbeState,
) -> tuple[int, str] | None:
    """用 Globalping 单探针测单个目标（严格消耗 1 次配额）。

    - TCP 节点只测 TCP SYN RTT，不做 ICMP 回退（探针连不上代理端口即淘汰，避免浪费配额与假活）；
    - UDP 节点（Hysteria2/TUIC）测 ICMP RTT；
    - 优先使用首个主锚点（默认 CN，直接过滤大陆不可达 IP），仅当该地区因无可用探针/服务端报错无法创建测量时才顺延尝试下一地区（HK/JP/TW）。
    """
    if state.done.is_set():
        return None
    proto = "ICMP" if is_udp else "TCP"
    opts: dict = {"protocol": proto, "packets": 3}
    if proto == "TCP":
        opts["port"] = port

    mid = None
    used_cc = regions[0]
    for cc in regions:
        if not state.take(1):
            return None
        status, created = _json_req_status(
            f"{GP_BASE}/measurements",
            payload={
                "target": host, "type": "ping",
                "locations": [{"country": cc, "limit": 1}],
                "measurementOptions": opts,
            },
            headers=hdrs, timeout=15,
        )
        if isinstance(created, dict) and created.get("id"):
            mid = created["id"]
            used_cc = cc
            break
        if status == 429:
            state.trip_rate_limit()
            return None
        if status in (400, 401, 403):
            # 客户端参数或鉴权错误，换地区只会白白多扣配额
            return None
    if not mid:
        return None

    # 已成功创建并扣除配额的测量，即便期间 state.done 置位也完成轮询以复用结果
    for _ in range(10):
        time.sleep(1.2)
        status, polled = _json_req_status(f"{GP_BASE}/measurements/{mid}", headers=hdrs, timeout=10)
        if status == 429:
            state.trip_rate_limit()
            return None
        if not isinstance(polled, dict):
            return None
        if polled.get("status") == "in-progress":
            continue
        for item in polled.get("results") or []:
            stats = (item.get("result") or {}).get("stats") or {}
            avg = stats.get("avg")
            if isinstance(avg, (int, float)) and avg > 0:
                probe_cc = (item.get("probe") or {}).get("country") or used_cc
                state.record_hit()
                return max(1, round(avg)), f"{probe_cc}-{proto}"
        return None
    return None


def _rotate_subnets(items: list[tuple[Node, int]], max_per_subnet: int) -> list[tuple[Node, int]]:
    """按 /24 网段随机打乱后轮转均匀抽样，避免按美国 Runner 延迟排序导致欧美节点垄断测速配额。"""
    buckets: dict[str, list[tuple[Node, int]]] = {}
    for n, ms in items:
        buckets.setdefault(n.subnet_key, []).append((n, ms))
    order = list(buckets.values())
    random.shuffle(order)
    rotated: list[tuple[Node, int]] = []
    for idx in range(max_per_subnet):
        for b in order:
            if idx < len(b):
                rotated.append(b[idx])
    return rotated


def pick_candidate_nodes(
    alive: list[tuple[Node, int]],
    max_targets: int,
    max_per_subnet: int = 3,
    max_per_cred: int = 3,
    max_per_sni_root: int = 3,
) -> list[tuple[Node, int]]:
    """按主机去重并前置多样性限额，三层无偏抽样出最值得送去严格验活与 CN 测速的候选节点。"""
    seen_host: set[str] = set()
    hinted: list[tuple[Node, int]] = []
    unlabeled: list[tuple[Node, int]] = []
    other_region: list[tuple[Node, int]] = []
    for n, ms in alive:
        hkey = n.server.lower()
        if hkey in seen_host:
            continue
        seen_host.add(hkey)
        if _has_asia_hint(n):
            hinted.append((n, ms))
        elif infer_country(n) == "??":
            unlabeled.append((n, ms))
        else:
            other_region.append((n, ms))

    candidates = (
        _rotate_subnets(hinted, max_per_subnet)
        + _rotate_subnets(unlabeled, max_per_subnet)
        + _rotate_subnets(other_region, max_per_subnet)
    )

    sub_cnt: Counter[str] = Counter()
    cred_cnt: Counter[str] = Counter()
    sni_cnt: Counter[str] = Counter()
    picked: list[tuple[Node, int]] = []
    for n, ms in candidates:
        if len(picked) >= max_targets:
            break
        if sub_cnt[n.subnet_key] >= max_per_subnet:
            continue
        if n.cred_key and cred_cnt[n.cred_key] >= max_per_cred:
            continue
        if not n.reality and n.sni_root and sni_cnt[n.sni_root] >= max_per_sni_root:
            continue
        picked.append((n, ms))
        sub_cnt[n.subnet_key] += 1
        if n.cred_key:
            cred_cnt[n.cred_key] += 1
        if not n.reality and n.sni_root:
            sni_cnt[n.sni_root] += 1
    return picked


def _pick_targets(
    alive: list[tuple[Node, int]],
    max_targets: int,
    max_per_subnet: int = 3,
    max_per_cred: int = 3,
) -> list[tuple[str, int, bool]]:
    return [
        (n.server, n.port, n.is_udp)
        for n, _ in pick_candidate_nodes(alive, max_targets, max_per_subnet, max_per_cred)
    ]


def measure_asia_rtt(
    alive: list[tuple[Node, int]],
    regions: tuple[str, ...] = ("CN", "HK", "JP", "TW"),
    max_targets: int = 220,
    target_hits: int = 92,
) -> dict[tuple[str, int], tuple[int, str]]:
    """对存活节点按主机与多样性前置筛选后，从中国大陆及亚洲点位（CN/HK/JP/TW）实测网络 RTT。"""
    uniq_targets = _pick_targets(alive, max_targets)
    measured: dict[tuple[str, int], tuple[int, str]] = {}

    # 1. 可选自定义亚洲探针（如免费 Vercel hnd1/hkg1 函数，分批测完所有 TCP 目标）
    if probe_url := os.environ.get("ASIA_PROBE_URL", "").strip():
        print(f"  [亚洲测速] 调用自定义亚洲探针 ({len(uniq_targets)} 个目标)...", flush=True)
        measured.update(_probe_via_custom_asia(uniq_targets, probe_url))
        print(f"  [亚洲测速] 自定义探针命中 {len(measured)}/{len(uniq_targets)}", flush=True)

    # 2. Globalping API（单探针 1 次/目标 + 达标早停；配 GLOBALPING_TOKEN 可提额至 500/h）
    need_more = max(0, target_hits - len(measured))
    remaining_targets = [t for t in uniq_targets if (t[0].lower(), t[1]) not in measured]
    if remaining_targets and need_more > 0:
        gp_hdrs: dict[str, str] = {}
        if tok := os.environ.get("GLOBALPING_TOKEN", "").strip():
            gp_hdrs["Authorization"] = f"Bearer {tok}"
        lim_status, lim = _json_req_status(f"{GP_BASE}/limits", headers=gp_hdrs, timeout=10)
        if not isinstance(lim, dict):
            print(f"  [亚洲测速] Globalping /limits 查询失败 (status={lim_status})，未命中节点将优雅降级", flush=True)
            return measured
        rem = ((lim.get("rateLimit") or {}).get("measurements") or {}).get("create", {}).get("remaining", 0)
        state = _ProbeState(remaining=rem - 5, target_hits=need_more)
        budget = min(len(remaining_targets), state.left)
        if budget > 0:
            print(
                f"  [亚洲测速] Globalping 单探针（主锚点 {regions[0]}，候选 {budget}，目标命中 {need_more}，剩余配额 {rem}）...",
                flush=True,
            )
            batch = remaining_targets[:budget]
            with ThreadPoolExecutor(max_workers=6) as ex:
                for (h, p, _), res in zip(
                    batch,
                    ex.map(lambda t: _gp_single(t[0], t[1], t[2], regions, gp_hdrs, state), batch),
                ):
                    if res:
                        measured[(h.lower(), p)] = res
            print(
                f"  [亚洲测速] Globalping 命中 {state.hits}，累计 {len(measured)}/{len(uniq_targets)}，剩余配额 {state.left}",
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


def _resolve_host(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        # 优先返回 IPv4，其次 IPv6
        for family in (socket.AF_INET, socket.AF_INET6):
            for info in infos:
                if info[0] == family:
                    return info[4][0]
    except Exception:
        return ""
    return ""


def lookup_geoip(nodes: list[Node]) -> dict[str, str]:
    """优先使用可选环境变量 GEOIP_BATCH_URL 查真实 IP 归属，否则回退到备注推断（不覆盖已识别地区）。"""
    geo_map: dict[str, str] = {}
    for n in nodes:
        hkey = n.server.lower()
        cc = infer_country(n)
        if geo_map.get(hkey, "??") == "??" or cc != "??":
            geo_map[hkey] = cc

    batch_url = os.environ.get("GEOIP_BATCH_URL", "").strip()
    if not batch_url:
        return geo_map

    uniq_hosts = list(dict.fromkeys(n.server.lower() for n in nodes))
    with ThreadPoolExecutor(max_workers=20) as ex:
        host_ip = {h: ip for h, ip in zip(uniq_hosts, ex.map(_resolve_host, uniq_hosts)) if ip}

    ips = list(dict.fromkeys(host_ip.values()))
    ip_cc: dict[str, str] = {}
    for i in range(0, len(ips), 100):
        res = _json_req(batch_url, payload=ips[i:i + 100], timeout=15)
        if isinstance(res, list):
            for item in res:
                if (
                    isinstance(item, dict)
                    and item.get("status") == "success"
                    and item.get("countryCode")
                    and item.get("query")
                ):
                    ip_cc[str(item["query"])] = str(item["countryCode"])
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
    top_n: int = 73,
    max_per_host: int = 1,
    max_per_subnet: int = 2,
    max_per_cred: int = 2,
    max_per_sni_root: int = 2,
) -> list[dict]:
    """优先中国大陆实测可达节点，其次其余亚洲实测节点，按延迟升序并强制分散主机、/24 网段、共享凭据与非 REALITY 同 SNI 根域名。"""
    ordered = sorted(
        records,
        key=lambda r: (
            not str(r.get("vantage") or "").startswith("CN-"),
            r["asia_delay"] is None,
            r["asia_delay"] if r["asia_delay"] is not None else r["runner_delay"],
        ),
    )
    picked: list[dict] = []
    picked_ids: set[int] = set()
    host_cnt: Counter[str] = Counter()
    sub_cnt: Counter[str] = Counter()
    cred_cnt: Counter[str] = Counter()
    sni_cnt: Counter[str] = Counter()

    # Pass 1: 严格多样性约束
    for idx, r in enumerate(ordered):
        if len(picked) >= top_n:
            break
        n: Node = r["node"]
        hkey = n.server.lower()
        if host_cnt[hkey] >= max_per_host:
            continue
        if sub_cnt[n.subnet_key] >= max_per_subnet:
            continue
        if n.cred_key and cred_cnt[n.cred_key] >= max_per_cred:
            continue
        if not n.reality and n.sni_root and sni_cnt[n.sni_root] >= max_per_sni_root:
            continue
        picked.append(r)
        picked_ids.add(idx)
        host_cnt[hkey] += 1
        sub_cnt[n.subnet_key] += 1
        if n.cred_key:
            cred_cnt[n.cred_key] += 1
        if not n.reality and n.sni_root:
            sni_cnt[n.sni_root] += 1

    # Pass 2: 若严格约束下不足 top_n，放宽网段/凭据限制但仍保持每主机最多 1 条
    if len(picked) < top_n:
        for idx, r in enumerate(ordered):
            if len(picked) >= top_n:
                break
            hkey = r["node"].server.lower()
            if idx in picked_ids or host_cnt[hkey] >= max_per_host:
                continue
            picked.append(r)
            host_cnt[hkey] += 1

    return picked
