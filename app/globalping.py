"""Globalping API client: Iran probe discovery + TCP ping measurements.

Globalping cannot test VPN handshakes; results here are TCP reachability
from a probe's network only, and are stored/displayed as such.
"""
import json, os, time, urllib.request, urllib.error

API = "https://api.globalping.io/v1"
OPERATOR_ASN = {"TCI": 58224, "Irancell": 44244, "MCI": 197207, "Rightel": 57218}
ASN_OPERATOR = {v: k for k, v in OPERATOR_ASN.items()}

def _req(method, path, body=None, token=None, timeout=30):
    headers = {"Content-Type": "application/json", "User-Agent": "vpn-aggregator/1.0"}
    token = token or os.environ.get("GLOBALPING_TOKEN")
    if token: headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode() or "{}")

def fetch_probes(country="IR"):
    _, data = _req("GET", "/probes")
    probes = data if isinstance(data, list) else data.get("probes", [])
    out = []
    for p in probes:
        loc = p.get("location") or {}
        if country and loc.get("country") != country: continue
        out.append(dict(asn=loc.get("asn"), network=loc.get("network"),
                        city=loc.get("city"), country=loc.get("country"),
                        tags=",".join(p.get("tags") or []),
                        operator=ASN_OPERATOR.get(loc.get("asn"))))
    return out

def sync_probes(agg, country="IR"):
    probes = fetch_probes(country)
    agg.db.q("DELETE FROM probes WHERE country=?", (country,))
    for p in probes:
        agg.db.q("INSERT OR REPLACE INTO probes(asn,network,city,country,tags,operator)"
                 " VALUES(?,?,?,?,?,?)",
                 (p["asn"], p["network"], p["city"], p["country"], p["tags"], p["operator"]))
    return probes

def limits():
    _, data = _req("GET", "/limits")
    return data

def tcp_ping_measurement(target, port, asn=None, country=None, limit=1, wait=60):
    """Create a TCP ping measurement and poll until finished.
    Returns list of dicts: asn, network, city, ok, latency_ms, error."""
    loc = {}
    if asn: loc["asn"] = asn
    if country: loc["country"] = country
    body = {"type": "ping", "target": target, "limit": limit,
            "locations": [loc] if loc else [{"magic": "world"}],
            "measurementOptions": {"protocol": "TCP", "port": port, "packets": 3}}
    status, created = _req("POST", "/measurements", body)
    mid = created.get("id")
    if not mid: raise RuntimeError(f"measurement not created: {created}")
    deadline = time.time() + wait
    while True:
        _, data = _req("GET", f"/measurements/{mid}")
        if data.get("status") == "finished" or time.time() > deadline:
            break
        time.sleep(2)
    results = []
    for r in data.get("results", []):
        probe = r.get("probe") or {}
        res = r.get("result") or {}
        stats = res.get("stats") or {}
        ok = res.get("status") == "finished" and (stats.get("loss") is not None
                                                  and stats.get("loss") < 100)
        results.append(dict(asn=probe.get("asn"), network=probe.get("network"),
                            city=probe.get("city"), country=probe.get("country"),
                            ok=bool(ok), latency_ms=stats.get("avg"),
                            error=None if ok else (res.get("rawOutput") or res.get("status") or "failed")[:200]))
    return results

def test_config_from_operator(agg, config_row, operator):
    """TCP-ping one config's server from the operator's ASN. Records result.
    Returns None when the operator has no known probe (Unavailable)."""
    asn = OPERATOR_ASN.get(operator)
    if not asn: raise ValueError(operator)
    if not agg.db.one("SELECT 1 FROM probes WHERE asn=?", (asn,)):
        return None
    results = tcp_ping_measurement(config_row["server"], config_row["port"],
                                   asn=asn, country="IR", limit=1)
    if not results:
        res = dict(ok=False, latency_ms=None, error="no probe answered")
        agg.record_result(config_row["id"], "globalping", res, operator=operator, asn=asn)
        return res
    r = results[0]
    # never attribute another network's answer to this operator
    if r["asn"] != asn:
        res = dict(ok=False, latency_ms=None,
                   error=f"probe ASN mismatch: got {r['asn']}, expected {asn}")
        agg.record_result(config_row["id"], "globalping", res, operator=operator, asn=asn)
        return res
    res = dict(ok=r["ok"], latency_ms=r["latency_ms"], error=r["error"])
    agg.record_result(config_row["id"], "globalping", res, operator=operator,
                      asn=asn, network=r["network"])
    return res

def test_healthy_configs(agg, operator="TCI", budget=50):
    """Rotate through healthy configs within the hourly test budget."""
    rows = agg.db.all(
        "SELECT c.* FROM configs c WHERE c.present=1 AND c.status='healthy'"
        " ORDER BY (SELECT MAX(tested_at) FROM test_results t"
        "           WHERE t.config_id=c.id AND t.kind='globalping' AND t.operator=?)"
        "          IS NOT NULL, (SELECT MAX(tested_at) FROM test_results t"
        "           WHERE t.config_id=c.id AND t.kind='globalping' AND t.operator=?)"
        " LIMIT ?", (operator, operator, budget))
    done = {}
    for row in rows:
        res = test_config_from_operator(agg, row, operator)
        if res is None: return {"unavailable": operator, "tested": 0}
        done[row["id"]] = res
    return {"unavailable": None, "tested": len(done), "results": done}
