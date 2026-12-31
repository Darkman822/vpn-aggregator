"""Fetch subscriptions with SSRF guard, ETag/hash short-circuit. Stdlib only."""
import hashlib, ipaddress, os, socket
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urlparse

MAX_BYTES = 5 * 1024 * 1024

def _assert_public(url):
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("only http/https URLs with a host are allowed")
    for info in socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80)):
        ip = ipaddress.ip_address(info[4][0])
        # Some networks (incl. Muse's sandbox) use fake-IP DNS in 198.18.0.0/15;
        # only skip that range when explicitly enabled for such an environment.
        if os.environ.get("ALLOW_FAKE_IP_DNS") == "1" and ip in ipaddress.ip_network("198.18.0.0/15"):
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"refusing non-public address for {u.hostname}")

def fetch(url, etag=None, last_modified=None, timeout=20):
    """Returns dict(status, body|None, etag, last_modified, hash, unchanged)."""
    _assert_public(url)
    headers = {"User-Agent": "v2rayNG/1.8.0"}
    if etag: headers["If-None-Match"] = etag
    if last_modified: headers["If-Modified-Since"] = last_modified
    try:
        with urlopen(Request(url, headers=headers), timeout=timeout) as r:
            final = r.geturl()
            if final != url: _assert_public(final)
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES: raise ValueError("subscription too large")
            text = body.decode("utf-8", "replace")
            return dict(status=r.status, body=text, etag=r.headers.get("ETag"),
                        last_modified=r.headers.get("Last-Modified"),
                        hash=hashlib.sha256(body).hexdigest(), unchanged=False)
    except HTTPError as e:
        if e.code == 304:
            return dict(status=304, body=None, etag=etag,
                        last_modified=last_modified, hash=None, unchanged=True)
        raise
