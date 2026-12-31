"""TCP reachability + real Xray tunnel test. Stdlib only."""
import json, os, socket, ssl, struct, subprocess, tempfile, time
from urllib.parse import urlparse

XRAY_BIN = os.environ.get("XRAY_BIN",
    os.path.join(os.path.dirname(__file__), "..", "bin", "xray"))
TEST_URL = os.environ.get("TEST_URL", "https://www.gstatic.com/generate_204")

def tcp_test(server, port, timeout=5):
    t0 = time.time()
    try:
        with socket.create_connection((server, port), timeout=timeout):
            return dict(ok=True, latency_ms=round((time.time() - t0) * 1000, 1), error=None)
    except Exception as e:
        return dict(ok=False, latency_ms=None, error=f"{type(e).__name__}: {e}"[:200])

def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

def xray_test(raw, timeout=12, xray_bin=None):
    """Run Xray with this config, request TEST_URL through the tunnel."""
    from .xray_builder import build_test_config
    port = _free_port()
    try:
        cfg = build_test_config(raw, port)
    except Exception as e:
        return dict(ok=False, latency_ms=None, error=f"build: {e}"[:200])
    proc = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(cfg, f); cfg_path = f.name
        proc = subprocess.Popen([xray_bin or XRAY_BIN, "run", "-c", cfg_path],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 5
        while time.time() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", "replace")[-300:]
                return dict(ok=False, latency_ms=None, error=f"xray exited: {err}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3): break
            except OSError:
                time.sleep(0.1)
        t0 = time.time()
        try:
            status = _https_via_socks5(port, TEST_URL, timeout)
            ok = status in (200, 204)
            return dict(ok=ok, latency_ms=round((time.time() - t0) * 1000, 1),
                        error=None if ok else f"HTTP {status}")
        except Exception as e:
            return dict(ok=False, latency_ms=None, error=f"{type(e).__name__}: {e}"[:200])
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill()
        try: os.unlink(cfg_path)
        except Exception: pass

def _https_via_socks5(socks_port, url, timeout):
    """Minimal SOCKS5 client + TLS + HTTP GET; returns HTTP status."""
    u = urlparse(url); host = u.hostname; port = u.port or 443
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00": raise OSError("socks5 auth rejected")
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port))
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise OSError(f"socks5 connect failed rep={head[1] if len(head) > 1 else '?'}")
    atyp = head[3]
    if atyp == 1: s.recv(4)
    elif atyp == 3: s.recv(s.recv(1)[0])
    elif atyp == 4: s.recv(16)
    s.recv(2)
    tls = (ssl.create_default_context().wrap_socket(s, server_hostname=host)
           if u.scheme == "https" else s)
    tls.sendall(f"GET {u.path or '/'} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    line = tls.recv(1024).split(b"\r\n", 1)[0].decode("utf-8", "replace")
    tls.close()
    return int(line.split()[1])
