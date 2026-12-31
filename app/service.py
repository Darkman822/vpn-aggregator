"""Phase 1: source management + subscription sync (new/removed detection)."""
from .db import DB
from .parser import parse_subscription
from . import fetcher

class Aggregator:
    def __init__(self, db_path="aggregator.db"):
        self.db = DB(db_path)

    # --- sources ---
    def add_source(self, name, url):
        cur = self.db.q("INSERT INTO sources(name,url) VALUES(?,?)", (name, url))
        return cur.lastrowid
    def update_source(self, sid, name=None, url=None, enabled=None):
        row = self.db.one("SELECT * FROM sources WHERE id=?", (sid,))
        if not row: raise KeyError(sid)
        self.db.q("UPDATE sources SET name=?,url=?,enabled=? WHERE id=?",
                  (name or row["name"], url or row["url"],
                   row["enabled"] if enabled is None else int(enabled), sid))
    def delete_source(self, sid):
        self.db.q("DELETE FROM config_sources WHERE source_id=?", (sid,))
        self.db.q("DELETE FROM sources WHERE id=?", (sid,))
        self._refresh_presence()
    def list_sources(self):
        return [dict(r) for r in self.db.all(
            "SELECT s.*, COUNT(cs.config_id) AS config_count FROM sources s "
            "LEFT JOIN config_sources cs ON cs.source_id=s.id GROUP BY s.id")]

    # --- sync ---
    def _refresh_presence(self):
        self.db.q("UPDATE configs SET present = EXISTS("
                  "SELECT 1 FROM config_sources WHERE config_id=configs.id)")

    def sync_source(self, sid, fetch_fn=fetcher.fetch):
        src = self.db.one("SELECT * FROM sources WHERE id=?", (sid,))
        if not src: raise KeyError(sid)
        try:
            res = fetch_fn(src["url"], src["etag"], src["last_modified"])
        except Exception as e:  # never log the URL itself
            self.db.q("UPDATE sources SET last_fetch_at=datetime('now'),"
                      "last_status='error',last_error=? WHERE id=?", (str(e)[:300], sid))
            return dict(ok=False, error=str(e)[:300])
        if res["unchanged"] or (res["hash"] and res["hash"] == src["last_hash"]):
            self.db.q("UPDATE sources SET last_fetch_at=datetime('now'),"
                      "last_status='unchanged',last_error=NULL WHERE id=?", (sid,))
            return dict(ok=True, unchanged=True, new=0, removed=0, total=0)
        configs = parse_subscription(res["body"])
        old_ids = {r[0] for r in self.db.all(
            "SELECT config_id FROM config_sources WHERE source_id=?", (sid,))}
        new_ids, added = set(), 0
        for c in configs:
            row = self.db.one("SELECT id FROM configs WHERE fingerprint=?", (c["fingerprint"],))
            if row:
                cid = row[0]
                self.db.q("UPDATE configs SET name=?,raw=?,last_seen_at=datetime('now') WHERE id=?",
                          (c["name"], c["raw"], cid))
            else:
                cid = self.db.q(
                    "INSERT INTO configs(fingerprint,protocol,server,port,name,raw) VALUES(?,?,?,?,?,?)",
                    (c["fingerprint"], c["protocol"], c["server"], c["port"], c["name"], c["raw"])).lastrowid
                added += 1
            new_ids.add(cid)
            self.db.q("INSERT OR IGNORE INTO config_sources VALUES(?,?)", (cid, sid))
        removed_ids = old_ids - new_ids
        for cid in removed_ids:
            self.db.q("DELETE FROM config_sources WHERE config_id=? AND source_id=?", (cid, sid))
        self._refresh_presence()
        self.db.q("UPDATE sources SET etag=?,last_modified=?,last_hash=?,"
                  "last_fetch_at=datetime('now'),last_status='ok',last_error=NULL WHERE id=?",
                  (res["etag"], res["last_modified"], res["hash"], sid))
        return dict(ok=True, unchanged=False, new=added,
                    removed=len(removed_ids), total=len(configs))

    def sync_all(self):
        return {s["id"]: self.sync_source(s["id"])
                for s in self.list_sources() if s["enabled"]}

    def stats(self):
        r = self.db.one(
            "SELECT COUNT(*) total, SUM(present) present,"
            " SUM(status='healthy') healthy, SUM(status='dead') dead,"
            " SUM(status='pending') pending FROM configs")
        return dict(r)

    # --- health check + filtering (phase 2) ---
    def record_result(self, config_id, kind, res, operator=None, asn=None, network=None):
        self.db.q("INSERT INTO test_results(config_id,kind,operator,asn,network,ok,latency_ms,error)"
                  " VALUES(?,?,?,?,?,?,?,?)",
                  (config_id, kind, operator, asn, network, int(res["ok"]),
                   res.get("latency_ms"), res.get("error")))

    def apply_xray_result(self, config_id, res, fail_threshold=3):
        """Hysteresis: dead after N consecutive failures, healthy on first success."""
        row = self.db.one("SELECT consecutive_failures FROM configs WHERE id=?", (config_id,))
        fails = 0 if res["ok"] else row[0] + 1
        status = "healthy" if res["ok"] else ("dead" if fails >= fail_threshold else "degraded")
        self.db.q("UPDATE configs SET status=?,consecutive_failures=?,last_latency_ms=?,"
                  "last_test_at=datetime('now') WHERE id=?",
                  (status, fails, res.get("latency_ms"), config_id))
        return status

    def health_check(self, config_ids=None, concurrency=10, fail_threshold=3,
                     tcp_fn=None, xray_fn=None):
        from concurrent.futures import ThreadPoolExecutor
        from . import tester
        tcp_fn = tcp_fn or tester.tcp_test
        xray_fn = xray_fn or tester.xray_test
        if config_ids:
            rows = [self.db.one("SELECT * FROM configs WHERE id=?", (i,)) for i in config_ids]
        else:
            rows = self.db.all("SELECT * FROM configs WHERE present=1")
        def check(row):
            tcp = tcp_fn(row["server"], row["port"])
            self.record_result(row["id"], "tcp", tcp)
            if not tcp["ok"]:
                res = dict(ok=False, latency_ms=None, error=f"tcp: {tcp['error']}")
                self.record_result(row["id"], "xray", res)
            else:
                res = xray_fn(row["raw"])
                self.record_result(row["id"], "xray", res)
            return row["id"], self.apply_xray_result(row["id"], res, fail_threshold), res
        with ThreadPoolExecutor(max_workers=max(1, concurrency)) as ex:
            return {cid: dict(status=st, **res) for cid, st, res in ex.map(check, rows)}

    # --- output subscription ---
    def output_subscription(self, max_latency_ms=None, operator=None, rename=True):
        import base64 as _b64
        sql = ("SELECT * FROM configs WHERE present=1 AND status='healthy'")
        args = []
        if max_latency_ms:
            sql += " AND (last_latency_ms IS NULL OR last_latency_ms<=?)"; args.append(max_latency_ms)
        if operator:  # only configs whose latest Globalping test on that operator succeeded
            sql += (" AND id IN (SELECT config_id FROM test_results WHERE kind='globalping'"
                    " AND operator=? AND ok=1 AND id=(SELECT MAX(id) FROM test_results t2"
                    " WHERE t2.config_id=test_results.config_id AND t2.kind='globalping'"
                    " AND t2.operator=?))")
            args += [operator, operator]
        sql += " ORDER BY last_latency_ms IS NULL, last_latency_ms"
        lines = []
        for r in self.db.all(sql, args):
            raw = r["raw"]
            if rename:
                from urllib.parse import quote
                label = f"{r['protocol']} {int(r['last_latency_ms'])}ms" if r["last_latency_ms"] else r["protocol"]
                raw = raw.split("#", 1)[0] + "#" + quote(label)
            lines.append(raw)
        return _b64.b64encode("\n".join(lines).encode()).decode()
