"""统一节点模型、前置校验、解析（URI / Base64 / Clash YAML）与三端导出。"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import urllib.parse as up
import uuid as uuid_mod
from dataclasses import dataclass

import yaml

SCHEMES = ("vmess://", "vless://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
UDP_PROTOS = frozenset(("hysteria2", "tuic"))
# 仅保留现代 AEAD 与 SS-2022 加密方式，前置剔除弱加密/过时算法
SS_CIPHERS = frozenset((
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
))
SS2022_KEY_LEN = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
HOST_RE = re.compile(r"^[A-Za-z0-9_.\-:]+$")
BAD_FREE_CDN_SUFFIXES = (".workers.dev", ".pages.dev")


def b64pad(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return s + "=" * (-len(s) % 4)


def _valid_uuid(val: str) -> bool:
    try:
        uuid_mod.UUID(val)
        return True
    except Exception:
        return False


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _ss2022_key_ok(method: str, password: str) -> bool:
    need = SS2022_KEY_LEN.get(method)
    if not need:
        return True
    try:
        return all(len(base64.b64decode(b64pad(part))) == need for part in password.split(":"))
    except Exception:
        return False


def _split_alpn(val) -> tuple[str, ...]:
    if not val:
        return ()
    if isinstance(val, (list, tuple)):
        return tuple(str(x).strip() for x in val if str(x).strip())
    return tuple(a.strip() for a in str(val).split(",") if a.strip())


def _is_true(val) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes")


@dataclass(frozen=True)
class Node:
    proto: str
    server: str
    port: int
    name: str = ""
    uuid: str = ""
    password: str = ""
    method: str = ""
    cipher: str = "auto"
    alter_id: int = 0
    flow: str = ""
    network: str = "tcp"
    tls: bool = False
    sni: str = ""
    host: str = ""
    path: str = ""
    service_name: str = ""
    fp: str = ""
    alpn: tuple[str, ...] = ()
    reality: bool = False
    pbk: str = ""
    sid: str = ""
    insecure: bool = False
    obfs: str = ""
    obfs_password: str = ""
    congestion_control: str = "bbr"

    @property
    def is_udp(self) -> bool:
        return self.proto in UDP_PROTOS

    @property
    def is_censorship_resistant(self) -> bool:
        """是否属于抗封锁且非免费额度易炸 CDN 节点（剔除裸 SS、明文 VMess/VLESS 及 *.workers.dev / *.pages.dev）。"""
        for host in (self.server, self.sni, self.host):
            h = (host or "").strip().lower()
            if h and h.endswith(BAD_FREE_CDN_SUFFIXES):
                return False
        if self.proto in ("hysteria2", "tuic", "trojan"):
            return True
        if self.proto == "vless":
            return self.reality or self.tls
        if self.proto == "vmess":
            return self.tls
        return False

    @property
    def sni_root(self) -> str:
        """提取非 IP 的 SNI/Host 根域名，用于限制共享免费池重复占坑。"""
        cand = (self.sni or self.host or "").strip().lower()
        if not cand or _is_ip_literal(cand):
            return ""
        parts = cand.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else cand

    @property
    def effective_insecure(self) -> bool:
        """非 REALITY 的公共 TLS 节点默认跳过证书校验，避免免费池自签或过期证书导致客户端握手失败。"""
        if self.reality:
            return False
        return bool(self.tls) or self.proto in ("trojan", "hysteria2", "tuic")

    @property
    def cred_key(self) -> str:
        return self.uuid or self.password

    @property
    def subnet_key(self) -> str:
        try:
            ip = ipaddress.ip_address(self.server)
            if ip.version == 4:
                return str(ipaddress.ip_network(f"{ip}/24", strict=False))
            return str(ipaddress.ip_network(f"{ip}/48", strict=False))
        except ValueError:
            parts = self.server.lower().split(".")
            return ".".join(parts[-2:]) if len(parts) >= 2 else self.server.lower()

    @property
    def fingerprint(self) -> str:
        """精确去重指纹：涵盖协议、地址、端口、加密方式、凭据与传输层关键参数。"""
        return "|".join((
            self.proto, self.server.lower(), str(self.port),
            self.method, self.cipher, str(self.alter_id),
            self.uuid, self.password, self.flow,
            self.network, "1" if self.tls else "0",
            self.sni.lower(), self.host.lower(), self.path, self.service_name,
            self.pbk, self.sid, ",".join(self.alpn),
            self.obfs, self.obfs_password,
        ))

    def _effective_sni(self) -> str:
        """返回合法的 TLS SNI（遵循 RFC 6066，不将裸 IP 字面量作为 SNI）。"""
        for cand in (self.sni, self.host, self.server):
            if cand and not _is_ip_literal(cand):
                return cand
        return ""

    def to_singbox(self, tag: str) -> dict | None:
        tls: dict = {}
        if self.proto in ("vmess", "vless", "trojan") and self.tls:
            tls = {"enabled": True, "insecure": self.effective_insecure}
            if sn := self._effective_sni():
                tls["server_name"] = sn
            if self.alpn:
                tls["alpn"] = list(self.alpn)
            if self.proto == "vless" and self.reality:
                ro: dict = {"enabled": True, "public_key": self.pbk}
                if self.sid:
                    ro["short_id"] = self.sid
                tls["reality"] = ro
                tls["utls"] = {"enabled": True, "fingerprint": self.fp or "chrome"}
            elif self.fp:
                tls["utls"] = {"enabled": True, "fingerprint": self.fp}

        tr: dict | None = None
        if self.proto in ("vmess", "vless", "trojan"):
            if self.network in ("ws", "websocket"):
                tr = {"type": "ws", "path": self.path or "/"}
                if self.host:
                    tr["headers"] = {"Host": self.host}
            elif self.network == "grpc":
                tr = {"type": "grpc", "service_name": self.service_name or self.path}

        if self.proto == "vmess":
            o = {
                "type": "vmess", "tag": tag, "server": self.server, "server_port": self.port,
                "uuid": self.uuid, "security": self.cipher or "auto", "alter_id": self.alter_id,
            }
        elif self.proto == "vless":
            o = {"type": "vless", "tag": tag, "server": self.server, "server_port": self.port, "uuid": self.uuid}
            if self.flow:
                o["flow"] = self.flow
        elif self.proto == "trojan":
            o = {"type": "trojan", "tag": tag, "server": self.server, "server_port": self.port, "password": self.password}
        elif self.proto == "ss":
            o = {
                "type": "shadowsocks", "tag": tag, "server": self.server, "server_port": self.port,
                "method": self.method, "password": self.password,
            }
        elif self.proto == "hysteria2":
            o = {"type": "hysteria2", "tag": tag, "server": self.server, "server_port": self.port, "password": self.password}
            if self.obfs == "salamander" and self.obfs_password:
                o["obfs"] = {"type": "salamander", "password": self.obfs_password}
            tls = {"enabled": True, "insecure": self.effective_insecure}
            if sn := self._effective_sni():
                tls["server_name"] = sn
        elif self.proto == "tuic":
            o = {
                "type": "tuic", "tag": tag, "server": self.server, "server_port": self.port,
                "uuid": self.uuid, "password": self.password,
                "congestion_control": self.congestion_control or "bbr",
                "udp_relay_mode": "native",
            }
            tls = {
                "enabled": True,
                "alpn": list(self.alpn) if self.alpn else ["h3"],
                "insecure": self.effective_insecure,
            }
            if sn := self._effective_sni():
                tls["server_name"] = sn
        else:
            return None

        if tls:
            o["tls"] = tls
        if tr:
            o["transport"] = tr
        return o

    def to_clash(self, name: str) -> dict | None:
        c: dict = {"name": name, "server": self.server, "port": self.port, "udp": True}
        if self.proto == "ss":
            c.update(type="ss", cipher=self.method, password=self.password)
            return c
        if self.proto == "hysteria2":
            c.update(type="hysteria2", password=self.password, **{"skip-cert-verify": self.effective_insecure})
            if self.sni and not _is_ip_literal(self.sni):
                c["sni"] = self.sni
            if self.obfs == "salamander" and self.obfs_password:
                c.update(obfs="salamander", **{"obfs-password": self.obfs_password})
            return c
        if self.proto == "tuic":
            c.update({
                "type": "tuic", "uuid": self.uuid, "password": self.password,
                "congestion-controller": self.congestion_control or "bbr",
                "udp-relay-mode": "native",
                "alpn": list(self.alpn) if self.alpn else ["h3"],
                "skip-cert-verify": self.effective_insecure,
            })
            if self.sni and not _is_ip_literal(self.sni):
                c["sni"] = self.sni
            return c

        if self.proto == "vmess":
            c.update(type="vmess", uuid=self.uuid, alterId=self.alter_id, cipher=self.cipher or "auto")
        elif self.proto == "vless":
            c.update(type="vless", uuid=self.uuid)
            if self.flow:
                c["flow"] = self.flow
        elif self.proto == "trojan":
            c.update(type="trojan", password=self.password)
        else:
            return None

        if self.tls:
            sn = self._effective_sni()
            if self.proto == "trojan":
                if sn:
                    c["sni"] = sn
            else:
                c["tls"] = True
                if sn:
                    c["servername"] = sn
            if self.effective_insecure:
                c["skip-cert-verify"] = True
            if self.alpn:
                c["alpn"] = list(self.alpn)
            if self.proto == "vless" and self.reality:
                ro: dict = {"public-key": self.pbk}
                if self.sid:
                    ro["short-id"] = self.sid
                c["reality-opts"] = ro
                c["client-fingerprint"] = self.fp or "chrome"
            elif self.fp:
                c["client-fingerprint"] = self.fp

        if self.network in ("ws", "websocket"):
            c["network"] = "ws"
            ws: dict = {"path": self.path or "/"}
            if self.host:
                ws["headers"] = {"Host": self.host}
            c["ws-opts"] = ws
        elif self.network == "grpc":
            c["network"] = "grpc"
            c["grpc-opts"] = {"grpc-service-name": self.service_name or self.path}
        return c

    def to_uri(self, name: str) -> str:
        host_fmt = f"[{self.server}]" if ":" in self.server else self.server
        if self.proto == "vmess":
            net = self.network if self.network in ("ws", "grpc") else "tcp"
            obj = {
                "v": "2", "ps": name, "add": self.server, "port": str(self.port),
                "id": self.uuid, "aid": str(self.alter_id), "scy": self.cipher or "auto",
                "net": net, "type": "none", "host": self.host,
                "path": (self.service_name or self.path) if net == "grpc" else self.path,
                "tls": "tls" if self.tls else "", "sni": self.sni,
                "alpn": ",".join(self.alpn), "fp": self.fp,
            }
            return "vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode()

        if self.proto == "ss":
            cred = base64.urlsafe_b64encode(f"{self.method}:{self.password}".encode()).decode().rstrip("=")
            return f"ss://{cred}@{host_fmt}:{self.port}#{up.quote(name)}"

        q: dict[str, str] = {}
        if self.proto in ("vless", "trojan"):
            if self.network in ("ws", "websocket"):
                q["type"] = "ws"
                if self.path:
                    q["path"] = self.path
                if self.host:
                    q["host"] = self.host
            elif self.network == "grpc":
                q["type"] = "grpc"
                if self.service_name or self.path:
                    q["serviceName"] = self.service_name or self.path
            if self.sni and not _is_ip_literal(self.sni):
                q["sni"] = self.sni
            if self.fp:
                q["fp"] = self.fp
            if self.alpn:
                q["alpn"] = ",".join(self.alpn)
            if self.effective_insecure:
                q["allowInsecure"] = "1"

        if self.proto == "vless":
            q["security"] = ("reality" if self.reality else "tls") if self.tls else "none"
            if self.flow:
                q["flow"] = self.flow
            if self.reality:
                q["pbk"] = self.pbk
                if self.sid:
                    q["sid"] = self.sid
            return f"vless://{self.uuid}@{host_fmt}:{self.port}?{up.urlencode(q, quote_via=up.quote)}#{up.quote(name)}"

        if self.proto == "trojan":
            qs = f"?{up.urlencode(q, quote_via=up.quote)}" if q else ""
            return f"trojan://{up.quote(self.password, safe='')}@{host_fmt}:{self.port}{qs}#{up.quote(name)}"

        if self.proto == "hysteria2":
            if self.sni and not _is_ip_literal(self.sni):
                q["sni"] = self.sni
            if self.effective_insecure:
                q["insecure"] = "1"
            if self.obfs == "salamander" and self.obfs_password:
                q["obfs"] = "salamander"
                q["obfs-password"] = self.obfs_password
            qs = f"?{up.urlencode(q, quote_via=up.quote)}" if q else ""
            return f"hysteria2://{up.quote(self.password, safe='')}@{host_fmt}:{self.port}{qs}#{up.quote(name)}"

        if self.proto == "tuic":
            q["congestion_control"] = self.congestion_control or "bbr"
            q["alpn"] = ",".join(self.alpn) if self.alpn else "h3"
            if self.sni and not _is_ip_literal(self.sni):
                q["sni"] = self.sni
            if self.effective_insecure:
                q["allow_insecure"] = "1"
            return (
                f"tuic://{self.uuid}:{up.quote(self.password, safe='')}@{host_fmt}:{self.port}"
                f"?{up.urlencode(q, quote_via=up.quote)}#{up.quote(name)}"
            )

        return ""


def make_node(**kw) -> Node | None:
    """统一构造并前置校验 Node，提前拦掉非法协议参数，避免拖慢 sing-box check。"""
    proto = str(kw.get("proto") or "").lower().strip()
    if proto == "hy2":
        proto = "hysteria2"
    if proto not in ("vmess", "vless", "trojan", "ss", "hysteria2", "tuic"):
        return None

    server = str(kw.get("server") or "").strip().strip("[]")
    if not server or not HOST_RE.match(server):
        return None
    try:
        port = int(str(kw.get("port") or 0))
    except Exception:
        return None
    if not (1 <= port <= 65535):
        return None

    uid = str(kw.get("uuid") or "").strip()
    pwd = str(kw.get("password") or "").strip()
    method = str(kw.get("method") or "").lower().strip()
    net = str(kw.get("network") or "tcp").lower().strip()
    if net == "websocket":
        net = "ws"
    if net == "http":
        return None
    if net not in ("tcp", "ws", "grpc"):
        net = "tcp"

    reality = bool(kw.get("reality"))
    pbk = str(kw.get("pbk") or "").strip()
    tls = bool(kw.get("tls")) or reality or proto in ("trojan", "hysteria2", "tuic")

    if proto in ("vmess", "vless", "tuic") and not _valid_uuid(uid):
        return None
    if proto in ("trojan", "hysteria2", "tuic") and not pwd:
        return None
    if proto == "ss":
        if method not in SS_CIPHERS or not pwd or not _ss2022_key_ok(method, pwd):
            return None
    if proto == "vless" and reality:
        # REALITY 不支持 WebSocket 传输，且必须提供有效公钥
        if not pbk or net == "ws":
            return None

    obfs = str(kw.get("obfs") or "").lower().strip()
    obfs_pwd = str(kw.get("obfs_password") or "").strip()
    if obfs and (obfs != "salamander" or not obfs_pwd):
        obfs, obfs_pwd = "", ""

    cc = str(kw.get("congestion_control") or "bbr").lower().strip()
    if cc not in ("bbr", "cubic", "new_reno"):
        cc = "bbr"
    try:
        alter_id = int(str(kw.get("alter_id") or 0).strip())
    except ValueError:
        alter_id = 0

    return Node(
        proto=proto,
        server=server,
        port=port,
        name=str(kw.get("name") or "").strip(),
        uuid=uid,
        password=pwd,
        method=method,
        cipher=str(kw.get("cipher") or "auto").strip(),
        alter_id=alter_id,
        flow=str(kw.get("flow") or "").strip(),
        network=net,
        tls=tls,
        sni=str(kw.get("sni") or "").strip(),
        host=str(kw.get("host") or "").strip(),
        path=str(kw.get("path") or "").strip(),
        service_name=str(kw.get("service_name") or "").strip(),
        fp=str(kw.get("fp") or "").strip(),
        alpn=_split_alpn(kw.get("alpn")),
        reality=reality,
        pbk=pbk,
        sid=str(kw.get("sid") or "").strip(),
        insecure=False if reality else bool(kw.get("insecure")),
        obfs=obfs,
        obfs_password=obfs_pwd,
        congestion_control=cc,
    )


def _try_b64(text: str) -> str:
    t = re.sub(r"\s+", "", text)
    if len(t) < 24:
        return ""
    try:
        raw = base64.b64decode(b64pad(t), validate=False).decode("utf-8", "ignore")
    except Exception:
        return ""
    return raw if "://" in raw and any(s in raw for s in SCHEMES) else ""


def _parse_ss_uri(netloc: str, name: str) -> Node | None:
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        userinfo = up.unquote(userinfo)
        if ":" in userinfo:
            method, _, pwd = userinfo.partition(":")
        else:
            try:
                dec = base64.b64decode(b64pad(userinfo)).decode("utf-8", "ignore")
            except Exception:
                return None
            method, _, pwd = dec.partition(":")
    else:
        try:
            dec = base64.b64decode(b64pad(netloc)).decode("utf-8", "ignore")
        except Exception:
            return None
        if "@" not in dec:
            return None
        mp, _, hostport = dec.rpartition("@")
        method, _, pwd = mp.partition(":")

    hp = up.urlsplit("//" + hostport)
    return make_node(proto="ss", name=name, server=hp.hostname, port=hp.port, method=method, password=pwd)


def parse_uri(uri: str) -> Node | None:
    uri = uri.strip()
    if "://" not in uri:
        return None
    frag = ""
    if "#" in uri:
        uri, frag = uri.split("#", 1)
    name = up.unquote(frag)
    try:
        if uri.startswith("vmess://"):
            obj = json.loads(base64.b64decode(b64pad(uri[8:])).decode("utf-8", "ignore"))
            net = (obj.get("net") or "tcp").lower()
            return make_node(
                proto="vmess", name=obj.get("ps") or name,
                server=obj.get("add"), port=obj.get("port"),
                uuid=obj.get("id"), alter_id=obj.get("aid"),
                cipher=obj.get("scy") or "auto", network=net,
                tls=str(obj.get("tls") or "").lower() in ("tls", "reality", "true"),
                sni=obj.get("sni") or obj.get("host") or "",
                host=obj.get("host") or "", path=obj.get("path") or "",
                service_name=(obj.get("path") or "") if net == "grpc" else "",
                fp=obj.get("fp") or "", alpn=obj.get("alpn") or "",
            )

        p = up.urlsplit(uri)
        sch = p.scheme.lower()
        if sch == "ss":
            return _parse_ss_uri(p.netloc, name)

        q = {k: v[0] for k, v in up.parse_qs(p.query, keep_blank_values=True).items()}
        user = up.unquote(p.username or "")
        pwd = up.unquote(p.password or "")
        full_auth = f"{user}:{pwd}" if p.password is not None else user

        if sch == "vless":
            sec = (q.get("security") or "").lower()
            return make_node(
                proto="vless", name=name, server=p.hostname, port=p.port, uuid=user,
                flow=q.get("flow"), network=q.get("type") or "tcp",
                tls=sec in ("tls", "reality", "xtls"), reality=(sec == "reality"),
                sni=q.get("sni") or q.get("peer"), host=q.get("host"), path=q.get("path"),
                service_name=q.get("serviceName"), fp=q.get("fp"), alpn=q.get("alpn"),
                pbk=q.get("pbk"), sid=q.get("sid"), insecure=_is_true(q.get("allowInsecure")),
            )
        if sch == "trojan":
            return make_node(
                proto="trojan", name=name, server=p.hostname, port=p.port, password=full_auth,
                network=q.get("type") or "tcp", tls=True,
                sni=q.get("sni") or q.get("peer"), host=q.get("host"), path=q.get("path"),
                service_name=q.get("serviceName"), fp=q.get("fp"), alpn=q.get("alpn"),
                insecure=_is_true(q.get("allowInsecure")),
            )
        if sch in ("hysteria2", "hy2"):
            return make_node(
                proto="hysteria2", name=name, server=p.hostname, port=p.port, password=full_auth,
                sni=q.get("sni") or q.get("peer"), insecure=_is_true(q.get("insecure")),
                obfs=q.get("obfs"), obfs_password=q.get("obfs-password"),
            )
        if sch == "tuic":
            return make_node(
                proto="tuic", name=name, server=p.hostname, port=p.port, uuid=user, password=pwd,
                sni=q.get("sni"), alpn=q.get("alpn") or "h3",
                congestion_control=q.get("congestion_control") or "bbr",
                insecure=_is_true(q.get("allow_insecure")),
            )
    except Exception:
        return None
    return None


def parse_clash_yaml(text: str) -> list[Node]:
    """使用 PyYAML 安全解析 Clash / Mihomo proxies 段。"""
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return []
    if not isinstance(doc, dict) or not isinstance(doc.get("proxies"), list):
        return []

    nodes: list[Node] = []
    for c in doc["proxies"]:
        if not isinstance(c, dict):
            continue
        ws = c.get("ws-opts") if isinstance(c.get("ws-opts"), dict) else {}
        ws_hdr = ws.get("headers") if isinstance(ws.get("headers"), dict) else {}
        grpc = c.get("grpc-opts") if isinstance(c.get("grpc-opts"), dict) else {}
        ro = c.get("reality-opts") if isinstance(c.get("reality-opts"), dict) else {}
        t = str(c.get("type") or "").lower()
        n = make_node(
            proto=t,
            name=c.get("name"),
            server=c.get("server"),
            port=c.get("port"),
            uuid=c.get("uuid"),
            password=c.get("password") or c.get("auth"),
            method=c.get("cipher") if t == "ss" else "",
            cipher=c.get("cipher") or "auto",
            alter_id=c.get("alterId") or 0,
            flow=c.get("flow"),
            network=c.get("network") or "tcp",
            tls=_is_true(c.get("tls")) or bool(ro),
            reality=str(c.get("tls") or "").lower() == "reality" or bool(ro),
            sni=c.get("servername") or c.get("sni"),
            host=ws_hdr.get("Host") or ws_hdr.get("host") or ws.get("host"),
            path=ws.get("path"),
            service_name=grpc.get("grpc-service-name"),
            fp=c.get("client-fingerprint"),
            alpn=c.get("alpn"),
            pbk=ro.get("public-key"),
            sid=ro.get("short-id"),
            insecure=_is_true(c.get("skip-cert-verify")),
            obfs=c.get("obfs"),
            obfs_password=c.get("obfs-password"),
            congestion_control=c.get("congestion-controller") or "bbr",
        )
        if n:
            nodes.append(n)
    return nodes


def extract(text: str) -> list[Node]:
    """任意订阅文本 -> 去错后的 Node 列表（支持双层 Base64 / URI / Clash YAML）。"""
    for _ in range(2):
        inner = _try_b64(text)
        if not inner:
            break
        text = inner

    if "proxies:" in text:
        yaml_nodes = parse_clash_yaml(text)
        if yaml_nodes:
            return yaml_nodes

    nodes: list[Node] = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        if not ln.startswith(SCHEMES):
            idx = min((i for i in (ln.find(s) for s in SCHEMES) if i > 0), default=-1)
            if idx > 0:
                ln = ln[idx:]
        if ln.startswith(SCHEMES):
            n = parse_uri(ln)
            if n:
                nodes.append(n)
    return nodes
