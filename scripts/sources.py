"""上游订阅源抓取（first-wins）、统一限流 HTTP 客户端与自动发现/自愈写回。"""
from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import re
import time
import urllib.error
import urllib.parse as up
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from node import Node, extract

UA_BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
UA_BOT = "free-nodes-daily/2.0 (+https://github.com/hulibuld/free-nodes-daily)"

GOOD_KEYS = ("all", "sub", "clash", "v2ray", "node", "list", "proxy", "mixed", "share", "config")
BAD_KEYS = (
    "readme", "license", "changelog", "contributing", ".github/", "docs/",
    "test", "example", "template", "package.json", "requirements",
)
VALID_EXTS = frozenset((".txt", ".yaml", ".yml", ".json", ".conf", ""))
TRUSTED_DISCOVERY_HOSTS = frozenset((
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "gitlab.com",
    "codeberg.org",
    "gitverse.ru",
))
MAX_BODY_BYTES = 8 * 1024 * 1024  # 8 MiB 硬上限，防止恶意大文件 OOM


def http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    retries: int = 3,
    max_bytes: int = MAX_BODY_BYTES,
) -> str:
    hdrs = {"User-Agent": UA_BROWSER, "Accept-Encoding": "gzip"}
    if headers:
        hdrs.update(headers)
    last_err = ""
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes + 1)
                if len(raw) > max_bytes:
                    print(f"    [warn] {url[:70]} 超过大小上限，跳过", flush=True)
                    return ""
                if "gzip" in (resp.headers.get("Content-Encoding") or "").lower():
                    raw = gzip.decompress(raw)
                return raw.decode("utf-8", "ignore")
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}"
            # 确定性 4xx（非 429）不再浪费时间重试
            if 400 <= e.code < 500 and e.code != 429:
                break
            if attempt < retries - 1:
                time.sleep(1.0 * (attempt + 1))
        except Exception as e:
            last_err = str(e)
            if attempt < retries - 1:
                time.sleep(1.0 * (attempt + 1))
    if last_err:
        print(f"    [warn] {url[:70]} 拉取失败: {last_err[:60]}", flush=True)
    return ""


def _date_candidates() -> list[str]:
    now_utc = dt.datetime.now(dt.timezone.utc)
    now_cn = now_utc + dt.timedelta(hours=8)
    yest_cn = now_cn - dt.timedelta(days=1)
    return list(dict.fromkeys((
        now_cn.strftime("%Y%m%d"),
        now_utc.strftime("%Y%m%d"),
        yest_cn.strftime("%Y%m%d"),
    )))


def _expand_urls(urls: list[str]) -> list[str]:
    dates = _date_candidates()
    out: list[str] = []
    for u in urls:
        if "{date}" in u:
            out.extend(u.replace("{date}", d) for d in dates)
        else:
            out.append(u)
    return list(dict.fromkeys(out))


def _rank_paths(paths: list[str], limit: int) -> list[str]:
    scored = []
    for p in paths:
        low = p.lower()
        ext = os.path.splitext(low)[1]
        if ext not in VALID_EXTS or any(b in low for b in BAD_KEYS):
            continue
        score = sum(1 for g in GOOD_KEYS if g in low)
        if score == 0:
            continue
        if ".meta." in low:
            score -= 3
        m = re.search(r"(\d{8})", p)
        scored.append((score, int(m.group(1)) if m else 0, p))
    scored.sort(key=lambda x: (-x[0], -x[1], x[2]))
    return [p for _, _, p in scored[:limit]]


def _is_trusted_discovery_url(url: str, allowed_hosts: set[str]) -> bool:
    try:
        parsed = up.urlsplit(url)
    except Exception:
        return False
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    if not host or host not in allowed_hosts:
        return False
    return True


def _discover_candidates(src: dict, token: str | None) -> list[str]:
    name = src["name"]
    platform = src.get("platform", "github")
    bare = name.split(":", 1)[1] if ":" in name else name
    found: list[str] = []

    allowed_hosts = set(TRUSTED_DISCOVERY_HOSTS)
    for orig in src.get("urls", []):
        h = (up.urlsplit(orig).hostname or "").lower()
        if h:
            allowed_hosts.add(h)

    if platform == "github":
        gh_hdr = {"User-Agent": UA_BOT, "Accept": "application/vnd.github+json"}
        if token:
            gh_hdr["Authorization"] = f"Bearer {token}"
        try:
            info = json.loads(http_get(f"https://api.github.com/repos/{bare}", headers=gh_hdr, retries=2))
            if isinstance(info, dict):
                branch = info.get("default_branch") or "main"
                tree = json.loads(http_get(
                    f"https://api.github.com/repos/{bare}/git/trees/{branch}?recursive=1",
                    headers=gh_hdr, retries=2,
                ))
                if isinstance(tree, dict):
                    blobs = [t["path"] for t in tree.get("tree", []) if isinstance(t, dict) and t.get("type") == "blob"]
                    found.extend(
                        f"https://raw.githubusercontent.com/{bare}/{branch}/{up.quote(p, safe='/')}"
                        for p in _rank_paths(blobs, 5)
                    )
        except Exception:
            pass

    readme_map = {
        "github": f"https://raw.githubusercontent.com/{bare}/HEAD/README.md",
        "gitlab": f"https://gitlab.com/{bare}/-/raw/HEAD/README.md",
        "codeberg": f"https://codeberg.org/{bare}/raw/branch/main/README.md",
    }
    if rurl := readme_map.get(platform):
        txt = http_get(rurl, retries=1, max_bytes=1024 * 1024)
        for u in re.findall(r"https://[^\s\)\"'<>\]`]+", txt):
            cleaned = u.rstrip(".,)")
            if not _is_trusted_discovery_url(cleaned, allowed_hosts):
                continue
            low = cleaned.lower()
            ext = os.path.splitext(up.urlsplit(low).path)[1]
            if ext in VALID_EXTS and any(
                re.search(rf"(?:^|[/_.-]){g}(?:$|[/_.-])", low)
                for g in ("sub", "clash", "v2ray", "node", "all")
            ):
                found.append(cleaned)

    tried = set(_expand_urls(src.get("urls", [])))
    return [u for u in dict.fromkeys(found) if u not in tried][:6]


def _pull_source(src: dict, cap: int, token: str | None) -> tuple[list[Node], dict, dict | None]:
    """对单个源按候选顺序尝试，首个成功解析出节点的 URL 胜出（first-wins）。"""
    for u in _expand_urls(src.get("urls", [])):
        txt = http_get(u)
        if not txt:
            continue
        ns = extract(txt)[:cap]
        if ns:
            stat = {
                "repo": src["name"], "platform": src.get("platform", "github"),
                "stars": src.get("stars", 0), "live": True, "nodes": len(ns), "urls_ok": [u],
            }
            return ns, stat, None

    # 主候选全部失败 -> 自动发现自愈
    for u in _discover_candidates(src, token):
        txt = http_get(u, retries=2)
        if not txt:
            continue
        ns = extract(txt)[:cap]
        if len(ns) >= 3:
            stat = {
                "repo": src["name"], "platform": src.get("platform", "github"),
                "stars": src.get("stars", 0), "live": True, "nodes": len(ns), "urls_ok": [u],
            }
            return ns, stat, {"repo": src["name"], "new_url": u}

    stat = {
        "repo": src["name"], "platform": src.get("platform", "github"),
        "stars": src.get("stars", 0), "live": False, "nodes": 0, "urls_ok": [],
    }
    return [], stat, None


def persist_healed(sources_path: str, healed: list[dict]) -> None:
    if not healed:
        return
    with open(sources_path, encoding="utf-8") as f:
        cfg = json.load(f)
    by_name = {h["repo"]: h["new_url"] for h in healed}
    changed = 0
    for s in cfg["sources"]:
        u = by_name.get(s["name"])
        if u and u not in s.get("urls", []):
            s["urls"] = [u] + [x for x in s.get("urls", []) if x != u]
            changed += 1
    if changed:
        tmp_path = f"{sources_path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp_path, sources_path)
        print(f"  [自愈] 已将 {changed} 个新地址写回 sources.json", flush=True)


def collect(sources_path: str, per_source_cap: int = 2500) -> tuple[list[Node], list[dict], list[dict]]:
    with open(sources_path, encoding="utf-8") as f:
        srcs = json.load(f)["sources"]
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")

    all_nodes: list[Node] = []
    stats: list[dict] = []
    healed: list[dict] = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for ns, st, h in ex.map(lambda s: _pull_source(s, per_source_cap, token), srcs):
            all_nodes.extend(ns)
            stats.append(st)
            if h:
                healed.append(h)
                print(f"  [自愈成功] {h['repo']} -> {h['new_url'][:80]}", flush=True)

    persist_healed(sources_path, healed)
    return all_nodes, stats, healed


def dedupe(nodes: list[Node]) -> list[Node]:
    seen: dict[str, Node] = {}
    for n in nodes:
        k = n.fingerprint
        cur = seen.get(k)
        if cur is None or (not cur.name and n.name):
            seen[k] = n
    return list(seen.values())
