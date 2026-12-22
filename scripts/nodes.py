"""节点解析与格式转换：URI / Clash YAML -> 内部节点模型 -> sing-box outbound & Clash proxy。"""
import base64
import json
import re
import urllib.parse as up

SCHEMES = ("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")


def b64pad(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return s + "=" * (-len(s) % 4)


def try_b64(text: str) -> str:
    """整份订阅常见 base64 包裹，解开返回原文，否则返回空串。"""
    t = re.sub(r"\s+", "", text)
    if not t or len(t) < 24:
        return ""
    try:
        raw = base64.b64decode(b64pad(t), validate=False).decode("utf-8", "ignore")
    except Exception:
        return ""
    if "://" in raw and sum(raw.count(s) for s in SCHEMES) >= 1:
        return raw
    return ""


def _q(u: str) -> dict:
    return {k: v[0] for k, v in up.parse_qs(u, keep_blank_values=True).items()}


def parse_uri(uri: str):
    """单条分享链接 -> 节点 dict，失败返回 None。"""
    uri = uri.strip()
    if not uri or "://" not in uri:
        return None
    frag = ""
    if "#" in uri:
        uri, frag = uri.split("#", 1)
    name = up.unquote(frag) or ""
    try:
        if uri.startswith("vmess://"):
            body = uri[len("vmess://"):]
            obj = json.loads(base64.b64decode(b64pad(body)).decode("utf-8", "ignore"))
            net = (obj.get("net") or "tcp").lower()
            n = {
                "proto": "vmess",
                "name": obj.get("ps") or name,
                "server": obj.get("add"),
                "port": int(str(obj.get("port") or 0)),
                "uuid": obj.get("id"),
                "alter_id": int(str(obj.get("aid") or 0)),
                "cipher": obj.get("scy") or "auto",
                "network": net,
                "tls": str(obj.get("tls") or "").lower() in ("tls", "reality", "true"),
                "sni": obj.get("sni") or obj.get("host") or "",
                "host": obj.get("host") or "",
                "path": obj.get("path") or "",
                "service_name": obj.get("path") or "" if net == "grpc" else "",
                "fp": obj.get("fp") or "",
                "alpn": obj.get("alpn") or "",
            }
            return _clean(n)

        p = up.urlsplit(uri)
        sch = p.scheme.lower()
        q = _q(p.query)
        host = p.hostname or ""
        port = p.port or 0
        user = up.unquote(p.username or "")
        pwd = up.unquote(p.password or "")

        if sch == "vless":
            reality = (q.get("security") or "").lower() == "reality"
            n = {
                "proto": "vless",
                "name": name,
                "server": host,
                "port": port,
                "uuid": user,
                "flow": q.get("flow") or "",
                "network": (q.get("type") or "tcp").lower(),
                "tls": (q.get("security") or "").lower() in ("tls", "reality", "xtls"),
                "sni": q.get("sni") or q.get("peer") or "",
                "host": q.get("host") or "",
                "path": q.get("path") or "",
                "service_name": q.get("serviceName") or "",
                "fp": q.get("fp") or "",
                "pbk": q.get("pbk") or "",
                "sid": q.get("sid") or "",
                "alpn": q.get("alpn") or "",
                "reality": reality,
                "insecure": q.get("allowInsecure") in ("1", "true"),
            }
            return _clean(n)

        if sch == "trojan":
            n = {
                "proto": "trojan",
                "name": name,
                "server": host,
                "port": port,
                "password": user or pwd,
                "network": (q.get("type") or "tcp").lower(),
                "tls": True,
                "sni": q.get("sni") or q.get("peer") or "",
                "host": q.get("host") or "",
                "path": q.get("path") or "",
                "alpn": q.get("alpn") or "",
                "fp": q.get("fp") or "",
                "insecure": q.get("allowInsecure") in ("1", "true"),
            }
            return _clean(n)

        if sch == "ss":
            method, pw, srv, prt = "", "", host, port
            if "@" in p.netloc:
                cred = up.unquote(p.username or "") + (":" + up.unquote(p.password) if p.password else "")
                if ":" in cred:
                    method, _, pw = cred.partition(":")
                else:
                    dec = _ss_dec(cred)
                    if dec:
                        method, _, pw = dec.partition(":")
            else:
                dec = _ss_dec(p.netloc)
                if not dec:
                    return None
                mp, _, hp = dec.rpartition("@")
                method, _, pw = mp.partition(":")
                srv, _, prt_s = hp.partition(":")
                prt = int(re.sub(r"[^0-9]", "", prt_s) or 0)
            if not _ss_method_ok(method):
                return None
            return _clean({"proto": "ss", "name": name, "server": srv, "port": prt,
                           "method": method, "password": pw})

        if sch in ("hysteria2", "hy2"):
            n = {
                "proto": "hysteria2",
                "name": name,
                "server": host,
                "port": port,
                "password": user or pwd,
                "sni": q.get("sni") or q.get("peer") or "",
                "insecure": q.get("insecure") in ("1", "true"),
                "obfs": q.get("obfs") or "",
                "obfs_password": q.get("obfs-password") or "",
            }
            return _clean(n)

        if sch == "tuic":
            n = {
                "proto": "tuic",
                "name": name,
                "server": host,
                "port": port,
                "uuid": user,
                "password": pwd,
                "sni": q.get("sni") or "",
                "alpn": q.get("alpn") or "h3",
                "insecure": q.get("allow_insecure") in ("1", "true"),
            }
            return _clean(n)
    except Exception:
        return None
    return None


SS_CIPHERS = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
              "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-128-cfb", "aes-256-cfb",
              "chacha20-ietf", "rc4-md5", "none", "aes-192-gcm", "2022-blake3-chacha20-poly1305")


def _ss_dec(s: str) -> str:
    try:
        d = base64.b64decode(b64pad(s)).decode("utf-8", "ignore")
        return d if ":" in d else ""
    except Exception:
        return ""


def _ss_method_ok(m: str) -> bool:
    m = (m or "").lower().strip()
    return m in SS_CIPHERS


def _clean(n: dict):
    if not n.get("server") or not n.get("port"):
        return None
    if not (0 < int(n["port"]) < 65536):
        return None
    n["server"] = str(n["server"]).strip("[]")
    if not re.match(r"^[A-Za-z0-9_\-.:]+$", n["server"]):
        return None
    return n


# ---------- Clash YAML 简易解析 ----------
def _flow_map(s: str):
    """解析 {k: v, k2: v2} 形式的单行 YAML map（不处理嵌套）。"""
    body = s.strip()[1:-1]
    out = {}
    depth = 0
    buf = ""
    parts = []
    for ch in body:
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    if buf:
        parts.append(buf)
    for p in parts:
        if ":" not in p:
            continue
        k, _, v = p.partition(":")
        k = k.strip().strip("\"'")
        v = v.strip().strip("\"'")
        if not k:
            continue
        out[k] = v
    return out or None


def parse_clash_yaml(text: str):
    """只解 proxies: 段，够用即可。"""
    out = []
    lines = text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if re.match(r"^proxies\s*:\s*$", ln):
            start = i + 1
            break
    if start is None:
        return out
    cur = None
    sub = None
    for ln in lines[start:]:
        if not ln.strip() or ln.strip().startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip())
        if indent == 0 and not ln.lstrip().startswith("-"):
            break
        s = ln.strip()
        if s.startswith("- "):
            if cur:
                out.append(cur)
            cur = {}
            sub = None
            s = s[2:].strip()
            # flow-style：- {"name":"x","type":"ss",...}
            if s.startswith("{") and s.endswith("}"):
                obj = _flow_map(s)
                if obj:
                    cur = obj
                    continue
        if cur is None:
            continue
        if s.endswith(":") and not s.startswith("-"):
            sub = s[:-1].strip()
            cur.setdefault(sub, {})
            continue
        if ":" not in s:
            continue
        k, _, v = s.partition(":")
        k = k.strip()
        v = v.strip().strip('"\'')
        if sub and (indent >= 4 or k in ("path", "headers", "Host", "public-key", "short-id")):
            if k.lower().startswith("host") or k == "Host":
                cur[sub]["host"] = v
            else:
                cur[sub][k] = v
        else:
            if not v and indent >= 4 and sub:
                continue
            cur[k] = v
            if indent <= 2:
                sub = None
    if cur:
        out.append(cur)

    nodes = []
    for c in out:
        t = str(c.get("type", "")).lower()
        try:
            port = int(str(c.get("port", 0)))
        except Exception:
            continue
        base_n = {"name": str(c.get("name", "")), "server": str(c.get("server", "")), "port": port,
                  "sni": str(c.get("servername") or c.get("sni") or ""),
                  "insecure": str(c.get("skip-cert-verify", "")).lower() == "true"}
        net = str(c.get("network", "tcp")).lower()
        ws = c.get("ws-opts") if isinstance(c.get("ws-opts"), dict) else {}
        grpc = c.get("grpc-opts") if isinstance(c.get("grpc-opts"), dict) else {}
        ro = c.get("reality-opts") if isinstance(c.get("reality-opts"), dict) else {}
        if t in ("vmess",):
            n = dict(base_n, proto="vmess", uuid=str(c.get("uuid", "")),
                     alter_id=int(str(c.get("alterId", 0) or 0)), cipher=str(c.get("cipher", "auto")),
                     network=net, tls=str(c.get("tls", "")).lower() == "true",
                     path=str(ws.get("path", "")), host=str(ws.get("host", "")),
                     service_name=str(grpc.get("grpc-service-name", "")),
                     fp=str(c.get("client-fingerprint", "")), alpn=str(c.get("alpn", "")))
        elif t == "vless":
            n = dict(base_n, proto="vless", uuid=str(c.get("uuid", "")), flow=str(c.get("flow", "")),
                     network=net, tls=str(c.get("tls", "")).lower() == "true",
                     path=str(ws.get("path", "")), host=str(ws.get("host", "")),
                     service_name=str(grpc.get("grpc-service-name", "")),
                     fp=str(c.get("client-fingerprint", "")), alpn=str(c.get("alpn", "")),
                     pbk=str(ro.get("public-key", "")), sid=str(ro.get("short-id", "")),
                     reality=str(c.get("tls", "")).lower() == "reality" or bool(ro))
        elif t == "trojan":
            n = dict(base_n, proto="trojan", password=str(c.get("password", "")),
                     network=net, tls=True, path=str(ws.get("path", "")), host=str(ws.get("host", "")),
                     alpn=str(c.get("alpn", "")), fp=str(c.get("client-fingerprint", "")))
        elif t == "ss":
            n = dict(base_n, proto="ss", method=str(c.get("cipher", "")), password=str(c.get("password", "")))
        elif t in ("hysteria2", "hy2"):
            n = dict(base_n, proto="hysteria2", password=str(c.get("password") or c.get("auth") or ""),
                     obfs=str(c.get("obfs", "")), obfs_password=str(c.get("obfs-password", "")))
        else:
            continue
        n = _clean(n)
        if n:
            nodes.append(n)
    return nodes


def extract(text: str):
    """任意文本 -> 节点列表（含 base64 包裹与 Clash YAML 两种形态）。"""
    nodes = []
    inner = try_b64(text)
    if inner:
        text = inner
    for ln in text.splitlines():
        ln = ln.strip()
        # 有些源在链接前带国旗/备注，从首个 scheme 处截断
        if not ln.startswith(SCHEMES):
            idx = min((i for i in (ln.find(s) for s in SCHEMES) if i > 0), default=-1)
            if idx > 0:
                ln = ln[idx:]
        if any(ln.startswith(s) for s in SCHEMES):
            n = parse_uri(ln)
            if n:
                nodes.append(n)
    if "proxies:" in text:
        nodes.extend(parse_clash_yaml(text))
    return nodes


def fp(n: dict) -> str:
    """去重指纹：协议+服务器+端口+凭据。"""
    cred = n.get("uuid") or n.get("password") or n.get("method", "") + n.get("password", "")
    return f"{n['proto']}|{n['server']}|{n['port']}|{cred}"