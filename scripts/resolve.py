"""上游链接自愈：写死的 URL 失效时，自动去仓库里找当前可用的订阅文件。"""
import json
import os
import re
import urllib.error
import urllib.request

UA = {"User-Agent": "Mozilla/5.0 (compatible; free-nodes-daily/1.0)"}

# 文件名里出现这些词，说明大概率是订阅本体
GOOD = ("all", "sub", "clash", "v2ray", "node", "list", "proxy", "mixed", "share", "config", "url")
# 出现这些词的基本可以跳过
BAD = ("readme", "license", "changelog", "contributing", ".github/", "docs/", "test",
       "example", "template", "package.json", "pnpm-lock", "yarn.lock", "requirements")
EXTS = (".txt", ".yaml", ".yml", ".json", ".conf", "")


def _get(url, token=None, timeout=25):
    h = dict(UA)
    if token:
        h["Authorization"] = "Bearer " + token
    h["Accept"] = "application/vnd.github+json"
    req = urllib.request.Request(url, headers=h)
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "ignore")


def _rank(paths, limit):
    """给候选文件打分：命中关键词越多越优先；同分时日期命名的取最新。"""
    scored = []
    for p in paths:
        low = p.lower()
        if not low.endswith(EXTS):
            continue
        if any(b in low for b in BAD):
            continue
        score = sum(1 for g in GOOD if g in low)
        if score == 0:
            continue
        # .meta. 之类是配置描述文件，优先级压低
        if ".meta." in low:
            score -= 3
        m = re.search(r"(\d{8})", p)
        dated = int(m.group(1)) if m else 0
        scored.append((score, dated, p))
    scored.sort(key=lambda x: (-x[0], -x[1], x[2]))
    return [p for _, _, p in scored[:limit]]


def discover_github(repo, token=None, limit=6):
    """列出仓库里最像订阅的文件，返回 raw 地址。"""
    try:
        info = json.loads(_get(f"https://api.github.com/repos/{repo}", token))
        branch = info.get("default_branch") or "main"
        tree = json.loads(_get(
            f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1", token))
        paths = [t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"]
        return [f"https://raw.githubusercontent.com/{repo}/{branch}/{p}"
                for p in _rank(paths, limit)]
    except Exception as e:
        print(f"    [discover] {repo} 目录读取失败: {str(e)[:50]}", flush=True)
        return []


def readme_urls(repo, platform="github", limit=6):
    """兜底：从 README 里挖订阅地址（含仓库自己换过域名的情况）。"""
    bases = {
        "github": f"https://raw.githubusercontent.com/{repo}/HEAD/README.md",
        "gitlab": f"https://gitlab.com/{repo}/-/raw/HEAD/README.md",
        "codeberg": f"https://codeberg.org/{repo}/raw/branch/main/README.md",
    }
    url = bases.get(platform)
    if not url:
        return []
    try:
        txt = _get(url)
    except Exception:
        return []
    found = re.findall(r"https?://[^\s\)\"'<>\]`]+", txt)
    keep = []
    for u in found:
        low = u.lower()
        if not any(g in low for g in ("sub", "clash", "v2ray", "node", "all")):
            continue
        if low.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".md")):
            continue
        keep.append(u.rstrip(".,)"))
    out = []
    for u in dict.fromkeys(keep):
        out.append(u)
        if len(out) >= limit:
            break
    return out


def candidates(source, token=None):
    """给一个源产出「值得再试一次」的新地址。"""
    name = source["name"]
    platform = source.get("platform", "github")
    prefix = f"{platform}:"
    bare = name[len(prefix):] if name.startswith(prefix) else name
    out = []
    if platform == "github":
        out.extend(discover_github(bare, token))
    out.extend(readme_urls(bare, platform))
    # 去掉已经试过的
    tried = set(source.get("urls", []))
    return [u for u in dict.fromkeys(out) if u not in tried]