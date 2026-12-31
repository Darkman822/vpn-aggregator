"""Stateless pipeline for GitHub Actions: fetch -> dedupe -> real Xray test
-> write output subscription files. No server, no database needed."""
import base64, json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from concurrent.futures import ThreadPoolExecutor
from app import fetcher, tester
from app.parser import parse_subscription

SOURCES = [
    ("morpheusadam verified-iran", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified-iran.txt"),
    ("0xRadikal iran", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/iran/configs_base64.txt"),
    ("CAA iran-verified", "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/iran-verified-base64.txt"),
    ("barry-far Sub1", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"),
    ("SylphNet", "https://raw.githubusercontent.com/ProblemTheCode/SylphNet-public/refs/heads/main/sub/sub.txt"),
]
MAX_TEST = int(os.environ.get("MAX_TEST", "3000"))
CONCURRENCY = int(os.environ.get("CONCURRENCY", "50"))
MAX_OUTPUT = int(os.environ.get("MAX_OUTPUT", "100"))

def main():
    seen, configs, per_source = {}, [], {}
    for name, url in SOURCES:
        try:
            body = fetcher.fetch(url)["body"]
            parsed = parse_subscription(body)
        except Exception as e:
            print(f"{name}: fetch failed {e}"); per_source[name] = 0; continue
        per_source[name] = len(parsed)
        for c in parsed:
            if c["fingerprint"] not in seen:
                seen[c["fingerprint"]] = c; configs.append(c)
    print(f"unique configs: {len(configs)} from {per_source}")
    # Iran-verified sources first, then the rest; cap the test batch
    batch = configs[:MAX_TEST]
    def check(c):
        tcp = tester.tcp_test(c["server"], c["port"], timeout=4)
        if not tcp["ok"]: return c, None
        res = tester.xray_test(c["raw"], timeout=10)
        return c, res
    healthy = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        for c, res in ex.map(check, batch):
            if res and res["ok"]:
                healthy.append((res["latency_ms"], c))
    healthy.sort(key=lambda x: x[0])
    print(f"healthy: {len(healthy)}/{len(batch)} tested")
    # speed-test the 150 lowest-latency configs; rank by real throughput
    candidates = healthy[:150]
    def speed(item):
        latency, c = item
        return latency, c, tester.speed_test(c["raw"], timeout=15)
    with ThreadPoolExecutor(max_workers=25) as ex:
        measured = list(ex.map(speed, candidates))
    measured.sort(key=lambda x: x[0])
    print("top speeds Mbps:", [m[2] for m in measured[:10]])
    speeds = {id(c): mbps for _, c, mbps in measured}
    # output pool = ALL healthy configs latency-sorted, not just speed-tested 150
    total_healthy = len(healthy)
    os.makedirs("output", exist_ok=True)
    # Shadowsocks only (only protocol pinging on Samad's Irancell).
    # The GitHub runner is in the US, so pure latency ranking fills the list
    # with US servers; cap each country so nearer countries get in too.
    ss_pool = [(l, c) for l, c in healthy if c["protocol"] == "shadowsocks"][:500]
    # simple country-based names: SS-DE-1, SS-NL-2, ...
    import socket as _socket, urllib.request as _ur
    def _country_map(pool):
        ips = {}
        for _, c in pool:
            try: ips[c["server"]] = _socket.gethostbyname(c["server"])
            except Exception: ips[c["server"]] = None
        uniq = sorted({ip for ip in ips.values() if ip})
        cc = {}
        def _lookup(ip):
            try:
                data = json.loads(_ur.urlopen(
                    f"https://api.country.is/{ip}", timeout=10).read())
                return ip, data.get("country") or "XX"
            except Exception:
                return ip, "XX"
        with ThreadPoolExecutor(max_workers=20) as ex:
            for ip, code in ex.map(_lookup, uniq):
                cc[ip] = code
        return {srv: cc.get(ip, "XX") for srv, ip in ips.items()}
    countries = _country_map(ss_pool)
    main_pool, per_country = [], {}
    for latency, c in ss_pool:
        cc = countries.get(c["server"], "XX")
        if per_country.get(cc, 0) >= 25: continue
        per_country[cc] = per_country.get(cc, 0) + 1
        main_pool.append((latency, c))
        if len(main_pool) >= MAX_OUTPUT: break
    print("output countries:", per_country)
    counters = {}
    lines = []
    for latency, c in main_pool:
        raw = c["raw"].split("#")[0]
        cc = countries.get(c["server"], "XX")
        counters[cc] = counters.get(cc, 0) + 1
        lines.append(f"{raw}#SS-{cc}-{counters[cc]}")
    with open("output/sub.txt", "w") as f:
        f.write(base64.b64encode("\n".join(lines).encode()).decode())
    with open("output/sub-plain.txt", "w") as f:
        f.write("\n".join(lines))
    # Iran reachability: TCP ping from the TCI probe via Globalping (budget 50/run)
    iran_lines = []
    try:
        from app import globalping
        top = measured[:50]
        def tci(item):
            latency, c, mbps = item
            try:
                res = globalping.tcp_ping_measurement(c["server"], c["port"],
                                                      asn=58224, country="IR", limit=1)
                ok = bool(res and res[0]["ok"] and res[0]["asn"] == 58224)
                return item, ok, (res[0]["latency_ms"] if res else None)
            except Exception:
                return item, False, None
        with ThreadPoolExecutor(max_workers=10) as ex:
            for (latency, c, mbps), ok, tci_ms in ex.map(tci, top):
                if ok:
                    raw = c["raw"].split("#")[0]
                    iran_lines.append(f"{raw}#{c['protocol']}-{mbps}Mbps-tci{int(tci_ms)}ms")
        print(f"TCI reachable: {len(iran_lines)}/50")
    except Exception as e:
        print("globalping step failed", e)
    with open("output/sub-iran.txt", "w") as f:
        f.write(base64.b64encode("\n".join(iran_lines).encode()).decode())
    stats = dict(updated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 sources=per_source, unique=len(configs),
                 tested=len(batch), healthy=total_healthy,
                 output=len(lines), tci_reachable=len(iran_lines))
    with open("output/stats.json", "w") as f:
        json.dump(stats, f, indent=2)
    print(json.dumps(stats))

if __name__ == "__main__":
    main()
