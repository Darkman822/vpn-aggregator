"""Convert a config link (vless/vmess/trojan/ss) into an Xray outbound dict."""
import base64, json
from urllib.parse import urlparse, parse_qs, unquote
from .parser import _b64decode

BAD_FP = {"ios", "edge", "qq"}  # rejected by Reality since Xray 26.9.8

def _stream(q):
    net = q.get("type", q.get("net", "tcp"))
    if net == "raw": net = "tcp"
    s = {"network": net}
    sec = q.get("security", "")
    if sec == "tls":
        s["security"] = "tls"
        s["tlsSettings"] = {"serverName": q.get("sni", q.get("host", "")),
                            "fingerprint": q.get("fp", "chrome"),
                            "allowInsecure": q.get("allowInsecure") in ("1", "true")}
        if q.get("alpn"): s["tlsSettings"]["alpn"] = q["alpn"].split(",")
    elif sec == "reality":
        fp = q.get("fp", "chrome")
        if fp in BAD_FP: fp = "chrome"  # normalize; caller records this
        s["security"] = "reality"
        s["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": fp,
                                "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                "spiderX": q.get("spx", "/")}
    if net == "ws":
        s["wsSettings"] = {"path": q.get("path", "/"),
                           "headers": {"Host": q.get("host", q.get("sni", ""))}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName", ""),
                             "multiMode": q.get("mode") == "multi"}
    elif net in ("xhttp", "splithttp"):
        s["xhttpSettings"] = {"path": q.get("path", "/"), "host": q.get("host", ""),
                              "mode": q.get("mode", "auto")}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": q.get("path", "/"), "host": q.get("host", "")}
    elif net == "tcp" and q.get("headerType") == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [q.get("path", "/")],
            "headers": {"Host": [q.get("host", "")]}}}}
    return s

def build_outbound(raw: str):
    scheme = raw.split("://", 1)[0].lower()
    if scheme in ("vless", "trojan"):
        u = urlparse(raw); q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if scheme == "vless":
            settings = {"address": u.hostname, "port": u.port,
                        "id": unquote(u.username or ""),
                        "encryption": q.get("encryption", "none")}
            if q.get("flow"): settings["flow"] = q["flow"]
            return {"protocol": "vless", "settings": settings,
                    "streamSettings": _stream(q)}
        return {"protocol": "trojan", "settings": {
            "address": u.hostname, "port": u.port,
            "password": unquote(u.username or "")}, "streamSettings": _stream(q)}
    if scheme == "vmess":
        d = json.loads(_b64decode(raw[8:]))
        q = {"type": d.get("net", "tcp"), "security": "tls" if d.get("tls") == "tls" else "",
             "sni": d.get("sni", ""), "host": d.get("host", ""), "path": d.get("path", "/"),
             "fp": d.get("fp", "chrome"), "alpn": d.get("alpn", "")}
        return {"protocol": "vmess", "settings": {
            "address": d["add"], "port": int(d["port"]), "id": d["id"],
            "alterId": int(d.get("aid", 0)), "security": d.get("scy", "auto")},
            "streamSettings": _stream(q)}
    if scheme == "ss":
        rest = raw[5:].split("#", 1)[0].split("?", 1)[0]
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            try: method_pw = _b64decode(userinfo)
            except Exception: method_pw = unquote(userinfo)
        else:
            method_pw, hostport = _b64decode(rest).rsplit("@", 1)
        method, _, password = method_pw.partition(":")
        host, _, port = hostport.rpartition(":")
        return {"protocol": "shadowsocks", "settings": {
            "address": host.strip("[]"), "port": int(port),
            "method": method, "password": password}}
    raise ValueError(f"unsupported protocol: {scheme}")

def build_test_config(raw: str, socks_port: int):
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": socks_port,
                          "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [build_outbound(raw)]}
