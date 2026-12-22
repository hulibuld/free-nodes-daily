"""节点 -> sing-box outbound / Clash proxy / 分享链接。只保留 sing-box 1.14 支持的类型。"""
import base64
import json
import urllib.parse as up


def singbox_outbound(n: dict, tag: str):
    p = n["proto"]
    tls = {}
    if p in ("vmess", "vless", "trojan"):
        if n.get("tls"):
            tls = {"enabled": True, "server_name": n.get("sni") or n.get("host") or n["server"],
                   "insecure": bool(n.get("insecure"))}
            if n.get("alpn"):
                tls["alpn"] = [a.strip() for a in n["alpn"].split(",") if a.strip()]
            if p == "vless" and n.get("reality"):
                if not n.get("pbk"):
                    return None
                tls["reality"] = {"enabled": True, "public_key": n["pbk"],
                                  "short_id": n.get("sid") or ""}
                # reality 必须带 uTLS
                tls["utls"] = {"enabled": True, "fingerprint": n.get("fp") or "chrome"}
            elif n.get("fp"):
                tls["utls"] = {"enabled": True, "fingerprint": n["fp"]}
    tr = None
    net = (n.get("network") or "tcp").lower()
    if net in ("ws", "websocket"):
        tr = {"type": "ws", "path": n.get("path") or "/"}
        h = n.get("host")
        if h:
            tr["headers"] = {"Host": h}
    elif net == "grpc":
        tr = {"type": "grpc", "service_name": n.get("service_name") or n.get("path") or ""}
    elif net == "http":
        tr = {"type": "http", "host": [n["host"]] if n.get("host") else []}

    if p == "vmess":
        o = {"type": "vmess", "tag": tag, "server": n["server"], "server_port": n["port"],
             "uuid": n["uuid"], "security": n.get("cipher") or "auto",
             "alter_id": n.get("alter_id") or 0}
    elif p == "vless":
        o = {"type": "vless", "tag": tag, "server": n["server"], "server_port": n["port"],
             "uuid": n["uuid"]}
        if n.get("flow"):
            o["flow"] = n["flow"]
    elif p == "trojan":
        o = {"type": "trojan", "tag": tag, "server": n["server"], "server_port": n["port"],
             "password": n["password"]}
    elif p == "ss":
        o = {"type": "shadowsocks", "tag": tag, "server": n["server"], "server_port": n["port"],
             "method": n["method"], "password": n["password"]}
    elif p == "hysteria2":
        o = {"type": "hysteria2", "tag": tag, "server": n["server"], "server_port": n["port"],
             "password": n["password"]}
        if n.get("obfs"):
            o["obfs"] = {"type": n["obfs"], "password": n.get("obfs_password") or ""}
        tls = {"enabled": True, "server_name": n.get("sni") or n["server"],
               "insecure": bool(n.get("insecure"))}
    elif p == "tuic":
        return None
    else:
        return None

    if tls:
        o["tls"] = tls
    if tr:
        o["transport"] = tr
    return o


def clash_proxy(n: dict, name: str) -> dict:
    p = n["proto"]
    c = {"name": name, "server": n["server"], "port": n["port"]}
    net = (n.get("network") or "tcp").lower()
    if p == "vmess":
        c.update({"type": "vmess", "uuid": n["uuid"], "alterId": n.get("alter_id") or 0,
                  "cipher": n.get("cipher") or "auto", "udp": True})
        use_tls = bool(n.get("tls"))
    elif p == "vless":
        c.update({"type": "vless", "uuid": n["uuid"], "udp": True})
        if n.get("flow"):
            c["flow"] = n["flow"]
        use_tls = bool(n.get("tls"))
    elif p == "trojan":
        c.update({"type": "trojan", "password": n["password"], "udp": True})
        use_tls = True
    elif p == "ss":
        c.update({"type": "ss", "cipher": n["method"], "password": n["password"], "udp": True})
        return c
    elif p == "hysteria2":
        c.update({"type": "hysteria2", "password": n["password"], "udp": True})
        if n.get("obfs"):
            c["obfs"] = n["obfs"]
            c["obfs-password"] = n.get("obfs_password") or ""
        if n.get("sni"):
            c["sni"] = n["sni"]
        c["skip-cert-verify"] = bool(n.get("insecure"))
        return c
    else:
        return None

    if use_tls:
        c["tls"] = True
        c["servername"] = n.get("sni") or n.get("host") or n["server"]
        if n.get("insecure"):
            c["skip-cert-verify"] = True
        if n.get("alpn"):
            c["alpn"] = [a.strip() for a in n["alpn"].split(",") if a.strip()]
        if n.get("fp"):
            c["client-fingerprint"] = n["fp"]
        if p == "vless" and n.get("reality") and n.get("pbk"):
            c["reality-opts"] = {"public-key": n["pbk"], "short-id": n.get("sid") or ""}
    if net in ("ws", "websocket"):
        c["network"] = "ws"
        c["ws-opts"] = {"path": n.get("path") or "/"}
        if n.get("host"):
            c["ws-opts"]["headers"] = {"Host": n["host"]}
    elif net == "grpc":
        c["network"] = "grpc"
        c["grpc-opts"] = {"grpc-service-name": n.get("service_name") or n.get("path") or ""}
    return c

def to_uri(n: dict, name: str) -> str:
    """节点 -> 分享链接（供 Shadowrocket / v2rayN 使用）。"""
    p = n["proto"]
    q = {}
    net = (n.get("network") or "tcp").lower()
    if net in ("ws", "websocket"):
        q["type"] = "ws"
        if n.get("path"):
            q["path"] = n["path"]
        if n.get("host"):
            q["host"] = n["host"]
    elif net == "grpc":
        q["type"] = "grpc"
        if n.get("service_name"):
            q["serviceName"] = n["service_name"]

    if p == "vmess":
        obj = {"v": "2", "ps": name, "add": n["server"], "port": str(n["port"]),
               "id": n["uuid"], "aid": str(n.get("alter_id") or 0), "scy": n.get("cipher") or "auto",
               "net": net if net in ("ws", "grpc") else "tcp", "type": "none",
               "host": n.get("host") or "", "path": n.get("path") or "",
               "tls": "tls" if n.get("tls") else "", "sni": n.get("sni") or "",
               "alpn": n.get("alpn") or "", "fp": n.get("fp") or ""}
        return "vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode()

    if p == "vless":
        if n.get("tls"):
            q["security"] = "reality" if n.get("reality") else "tls"
        else:
            q["security"] = "none"
        if n.get("sni"):
            q["sni"] = n["sni"]
        if n.get("fp"):
            q["fp"] = n["fp"]
        if n.get("alpn"):
            q["alpn"] = n["alpn"]
        if n.get("flow"):
            q["flow"] = n["flow"]
        if n.get("reality") and n.get("pbk"):
            q["pbk"] = n["pbk"]
            q["sid"] = n.get("sid") or ""
        if n.get("insecure"):
            q["allowInsecure"] = "1"
        qs = up.urlencode({k: v for k, v in q.items() if v not in ("", None)})
        return f"vless://{n['uuid']}@{n['server']}:{n['port']}?{qs}#{up.quote(name)}"

    if p == "trojan":
        if n.get("sni"):
            q["sni"] = n["sni"]
        if n.get("path"):
            q["path"] = n["path"]
        if n.get("host"):
            q["host"] = n["host"]
        if n.get("insecure"):
            q["allowInsecure"] = "1"
        qs = up.urlencode({k: v for k, v in q.items() if v not in ("", None)})
        return f"trojan://{up.quote(str(n['password']))}@{n['server']}:{n['port']}?{qs}#{up.quote(name)}"

    if p == "ss":
        cred = base64.urlsafe_b64encode(f"{n['method']}:{n['password']}".encode()).decode().rstrip("=")
        return f"ss://{cred}@{n['server']}:{n['port']}#{up.quote(name)}"

    if p == "hysteria2":
        if n.get("sni"):
            q["sni"] = n["sni"]
        if n.get("insecure"):
            q["insecure"] = "1"
        if n.get("obfs"):
            q["obfs"] = n["obfs"]
            if n.get("obfs_password"):
                q["obfs-password"] = n["obfs_password"]
        qs = up.urlencode({k: v for k, v in q.items() if v not in ("", None)})
        return f"hysteria2://{up.quote(str(n['password']))}@{n['server']}:{n['port']}?{qs}#{up.quote(name)}"

    return ""
