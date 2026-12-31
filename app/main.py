"""FastAPI app: dashboard + management API + output subscription."""
import os, secrets, threading, time
from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, JSONResponse
from .service import Aggregator
from .auth import Sessions, hash_password, verify_password

DB_PATH = os.environ.get("DB_PATH", "aggregator.db")
agg = Aggregator(DB_PATH)
sessions = Sessions()
app = FastAPI(title="VPN Subscription Aggregator")
_login_fails = {}

def _setting(key, default=None):
    r = agg.db.one("SELECT value FROM settings WHERE key=?", (key,))
    return r[0] if r else default
def _set_setting(key, value):
    agg.db.q("INSERT INTO settings(key,value) VALUES(?,?)"
             " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

def ensure_admin():
    if not agg.db.one("SELECT id FROM users LIMIT 1"):
        user = os.environ.get("ADMIN_USER", "admin")
        pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        agg.db.q("INSERT INTO users(username,password_hash) VALUES(?,?)",
                 (user, hash_password(pw)))
        if not os.environ.get("ADMIN_PASSWORD"):
            print(f"[aggregator] admin created: user={user} password={pw} (change it!)")
    if not _setting("output_token"):
        _set_setting("output_token", secrets.token_urlsafe(24))
ensure_admin()

def require_auth(req: Request):
    user = sessions.check(req.cookies.get("session"))
    if not user: raise HTTPException(401, "login required")
    return user

@app.get("/", response_class=HTMLResponse)
def dashboard():
    path = os.path.join(os.path.dirname(__file__), "dashboard.html")
    return open(path, encoding="utf-8").read()

@app.post("/api/login")
async def login(req: Request):
    body = await req.json()
    ip = req.client.host if req.client else "?"
    fails = [t for t in _login_fails.get(ip, []) if time.time() - t < 300]
    if len(fails) >= 10: raise HTTPException(429, "too many attempts")
    row = agg.db.one("SELECT password_hash FROM users WHERE username=?",
                     (body.get("username", ""),))
    if not row or not verify_password(body.get("password", ""), row[0]):
        fails.append(time.time()); _login_fails[ip] = fails
        raise HTTPException(401, "bad credentials")
    resp = JSONResponse({"ok": True})
    resp.set_cookie("session", sessions.issue(body["username"]),
                    httponly=True, samesite="lax", max_age=sessions.ttl)
    return resp

@app.post("/api/logout")
def logout():
    resp = JSONResponse({"ok": True}); resp.delete_cookie("session"); return resp

@app.get("/api/stats")
def stats(req: Request):
    require_auth(req)
    s = agg.stats()
    s["sources"] = agg.db.one("SELECT COUNT(*) FROM sources")[0]
    r = agg.db.one("SELECT MAX(last_fetch_at) FROM sources")
    s["last_update"] = r[0] if r else None
    return s

OPERATORS = [("Globalping Iran", None), ("TCI", 58224),
             ("Irancell", 44244), ("MCI", 197207)]

@app.get("/api/operators")
def operators(req: Request):
    require_auth(req)
    out = []
    for name, asn in OPERATORS:
        if asn is None:
            avail = agg.db.one("SELECT COUNT(*) FROM probes WHERE country='IR'")[0] > 0
            op_filter, args = "operator IS NOT NULL", []
        else:
            avail = agg.db.one("SELECT COUNT(*) FROM probes WHERE asn=?", (asn,))[0] > 0
            op_filter, args = "asn=?", [asn]
        ok = agg.db.one(f"SELECT COUNT(*) FROM test_results WHERE kind='globalping' AND ok=1 AND {op_filter}", args)[0]
        fail = agg.db.one(f"SELECT COUNT(*) FROM test_results WHERE kind='globalping' AND ok=0 AND {op_filter}", args)[0]
        out.append(dict(name=name, asn=asn, available=bool(avail), ok=ok, fail=fail))
    return out

@app.get("/api/sources")
def list_sources(req: Request):
    require_auth(req)
    # never expose input subscription URLs
    return [{k: v for k, v in s.items() if k != "url"} for s in agg.list_sources()]

@app.post("/api/sources")
async def add_source(req: Request):
    require_auth(req); body = await req.json()
    if not body.get("name") or not body.get("url"):
        raise HTTPException(400, "name and url required")
    return {"id": agg.add_source(body["name"], body["url"])}

@app.delete("/api/sources/{sid}")
def delete_source(sid: int, req: Request):
    require_auth(req); agg.delete_source(sid); return {"ok": True}

@app.post("/api/sources/{sid}/sync")
def sync_one(sid: int, req: Request):
    require_auth(req); return agg.sync_source(sid)

@app.post("/api/sync")
def sync_all(req: Request):
    require_auth(req); return agg.sync_all()

@app.get("/api/configs")
def configs(req: Request, q: str = "", status: str = "", protocol: str = ""):
    require_auth(req)
    sql = ("SELECT id,protocol,server,port,name,country,status,last_latency_ms,"
           "last_test_at,consecutive_failures FROM configs WHERE present=1")
    args = []
    if q: sql += " AND (name LIKE ? OR server LIKE ?)"; args += [f"%{q}%"] * 2
    if status: sql += " AND status=?"; args.append(status)
    if protocol: sql += " AND protocol=?"; args.append(protocol)
    sql += " ORDER BY last_latency_ms IS NULL, last_latency_ms LIMIT 500"
    return [dict(r) for r in agg.db.all(sql, args)]

@app.get("/api/configs/{cid}/history")
def history(cid: int, req: Request):
    require_auth(req)
    return [dict(r) for r in agg.db.all(
        "SELECT * FROM test_results WHERE config_id=? ORDER BY id DESC LIMIT 100", (cid,))]

@app.post("/api/health-check")
def health_check(req: Request):
    require_auth(req)
    return agg.health_check(concurrency=int(_setting("concurrency", "10")))

@app.get("/api/errors")
def errors(req: Request):
    require_auth(req)
    return [dict(r) for r in agg.db.all(
        "SELECT kind,error,tested_at FROM test_results WHERE ok=0"
        " ORDER BY id DESC LIMIT 50")]

@app.get("/api/output")
def output_info(req: Request):
    require_auth(req)
    return {"path": f"/sub/{_setting('output_token')}"}

@app.post("/api/output/rotate")
def rotate(req: Request):
    require_auth(req)
    _set_setting("output_token", secrets.token_urlsafe(24))
    return {"path": f"/sub/{_setting('output_token')}"}

@app.get("/sub/{token}")
def subscription(token: str, operator: str = ""):
    if token != _setting("output_token"):
        raise HTTPException(404, "not found")
    body = agg.output_subscription(
        max_latency_ms=float(_setting("max_latency_ms")) if _setting("max_latency_ms") else None,
        operator=operator or None)
    return PlainTextResponse(body, headers={
        "Profile-Update-Interval": "6",
        "Subscription-Userinfo": "upload=0; download=0; total=0; expire=0"})

def _scheduler():
    fetch_min = int(os.environ.get("FETCH_INTERVAL_MIN", "30"))
    test_min = int(os.environ.get("TEST_INTERVAL_MIN", "15"))
    last_fetch = last_test = last_probes = last_gp = 0
    while True:
        now = time.time()
        try:
            if now - last_fetch >= fetch_min * 60:
                agg.sync_all(); last_fetch = now
            if now - last_test >= test_min * 60:
                agg.health_check(concurrency=int(_setting("concurrency", "10")))
                last_test = now
            if now - last_probes >= 6 * 3600:
                from . import globalping; globalping.sync_probes(agg); last_probes = now
            if now - last_gp >= 3600:  # hourly, within Globalping rate budget
                from . import globalping
                globalping.test_healthy_configs(
                    agg, "TCI", budget=int(_setting("globalping_budget", "50")))
                last_gp = now
        except Exception as e:
            print(f"[scheduler] {type(e).__name__}: {e}")
        time.sleep(30)

if os.environ.get("SCHEDULER", "1") == "1":
    threading.Thread(target=_scheduler, daemon=True).start()

@app.post("/api/probes/sync")
def probes_sync(req: Request):
    require_auth(req)
    from . import globalping
    probes = globalping.sync_probes(agg)
    return {"iran_probes": len(probes),
            "operators": {op: sum(1 for p in probes if p["operator"] == op)
                          for op in globalping.OPERATOR_ASN}}

@app.post("/api/globalping/test")
def globalping_test(req: Request, operator: str = "TCI", budget: int = 20):
    require_auth(req)
    from . import globalping
    if operator not in globalping.OPERATOR_ASN:
        raise HTTPException(400, "unknown operator")
    return globalping.test_healthy_configs(agg, operator, min(budget, 100))
