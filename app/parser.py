"""Parse subscription bodies into normalized config records. Stdlib only."""
import base64, hashlib, json, re
from urllib.parse import urlparse, parse_qs, unquote

def _b64decode(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")

def decode_subscription(body: str) -> list[str]:
    body = body.strip()
    if "://" not in body:
        try: body = _b64decode(body)
        except Exception: return []
    return [l.strip() for l in body.splitlines() if "://" in l]

def _fp(*parts):
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:32]

def parse_config(line: str):
    line = line.strip()
    scheme = line.split("://", 1)[0].lower()
    try:
        if scheme in ("vless", "trojan"):
            u = urlparse(line); q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if not u.hostname or not u.port: return None
            key = tuple(sorted((k, q[k]) for k in
                ("type","security","sni","pbk","sid","fp","path","host","serviceName","flow") if k in q))
            return dict(protocol=scheme, server=u.hostname, port=u.port,
                        name=unquote(u.fragment or ""), raw=line,
                        fingerprint=_fp(scheme, u.hostname, u.port, unquote(u.username or ""), key))
        if scheme == "vmess":
            d = json.loads(_b64decode(line[8:]))
            if not d.get("add") or not d.get("port"): return None
            return dict(protocol="vmess", server=d["add"], port=int(d["port"]),
                        name=d.get("ps", ""), raw=line,
                        fingerprint=_fp("vmess", d["add"], d["port"], d.get("id",""),
                                        d.get("net",""), d.get("tls",""), d.get("path",""), d.get("host","")))
        if scheme == "ss":
            rest = line[5:]; name = ""
            if "#" in rest: rest, name = rest.split("#", 1); name = unquote(name)
            if "?" in rest: rest = rest.split("?", 1)[0]
            if "@" in rest:  # SIP002
                userinfo, hostport = rest.rsplit("@", 1)
                try: method_pw = _b64decode(userinfo)
                except Exception: method_pw = unquote(userinfo)
            else:  # legacy whole-base64
                decoded = _b64decode(rest)
                method_pw, hostport = decoded.rsplit("@", 1)
            host, _, port = hostport.rpartition(":")
            host = host.strip("[]")
            if not host or not port.isdigit(): return None
            return dict(protocol="shadowsocks", server=host, port=int(port),
                        name=name, raw=line,
                        fingerprint=_fp("ss", host, port, method_pw))
    except Exception:
        return None
    return None

def parse_subscription(body: str):
    out, seen = [], set()
    for line in decode_subscription(body):
        c = parse_config(line)
        if c and c["fingerprint"] not in seen:
            seen.add(c["fingerprint"]); out.append(c)
    return out
