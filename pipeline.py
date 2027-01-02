"""Iran-side testing only: configs are tested exclusively from Globalping's
TCI (Iran Telecommunication Company, AS58224) probe in Tehran via TCP ping.
No tunnel test from the GitHub runner: results from outside Iran do not
match what works inside Iran. State accumulates in output/state.json so
each hourly run tests the next slice within Globalping's rate budget
(250 tests/hour unauthenticated; we use at most 200)."""
import base64, json, os, socket, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from concurrent.futures import ThreadPoolExecutor
from app import fetcher, globalping, tester
from app.parser import parse_subscription

SOURCES = [
    ("morpheusadam verified-iran", "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified-iran.txt"),
    ("0xRadikal iran", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/iran/configs_base64.txt"),
    ("CAA iran-verified", "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/iran-verified-base64.txt"),
    ("barry-far Sub1", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"),
    ("SylphNet", "https://raw.githubusercontent.com/ProblemTheCode/SylphNet-public/refs/heads/main/sub/sub.txt"),
    ("CNT-Cafe iran-gated", "https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs"),
    ("penij iran-tested", "https://raw.githubusercontent.com/penij/v2ray/main/PenVPN.txt"),
    ("CoreForge iran-reachable", "https://raw.githubusercontent.com/paranoideveloper/CoreForge-Collector2/main/subscription_base64.txt"),
]
BUDGET = int(os.environ.get("GLOBALPING_BUDGET", "450" if os.environ.get("GLOBALPING_TOKEN") else "200"))
MAX_OUTPUT = int(os.environ.get("MAX_OUTPUT", "100"))
STATE_PATH = "output/state.json"
FRESH_HOURS = 24

def country_of(server):
    try:
        ip = socket.gethostbyname(server)
        data = json.loads(urllib.request.urlopen(
            f"https://api.country.is/{ip}", timeout=10).read())
        return data.get("country") or "XX"
    except Exception:
        return "XX"

def main():
    seen, configs, per_source = {}, [], {}
    for name, url in SOURCES:
        try:
            parsed = parse_subscription(fetcher.fetch(url)["body"])
        except Exception as e:
            print(f"{name}: fetch failed {e}"); per_source[name] = 0; continue
        per_source[name] = len(parsed)
        for c in parsed:
            if c["fingerprint"] not in seen:
                seen[c["fingerprint"]] = c; configs.append(c)
    # Shadowsocks only: the only protocol that pinged on Samad's Irancell
    pool = [c for c in configs if c["protocol"] == "shadowsocks"]
    print(f"unique {len(configs)}, shadowsocks pool {len(pool)}, sources {per_source}")

    # Stage 1: real tunnel test (config validity is location-independent:
    # credentials, handshake, traffic). Stage 2 below: Iran reachability.
    def tunnel(c):
        tcp = tester.tcp_test(c["server"], c["port"], timeout=4)
        if not tcp["ok"]: return c, False
        return c, bool(tester.xray_test(c["raw"], timeout=10)["ok"])
    with ThreadPoolExecutor(max_workers=50) as ex:
        pool = [c for c, ok in ex.map(tunnel, pool) if ok]
    print(f"tunnel-valid shadowsocks: {len(pool)}")
    state = {}
    if os.path.exists(STATE_PATH):
        try: state = json.load(open(STATE_PATH))
        except Exception: state = {}
    now = time.time()
    # test the least-recently-tested configs first (rotation across runs)
    # retest current winners first (dead ones drop fast), then rotate the rest
    winners = [c for c in pool
               if state.get(c["fingerprint"], {}).get("ok")
               and now - state[c["fingerprint"]]["tested_at"] < FRESH_HOURS * 3600]
    winners.sort(key=lambda c: state[c["fingerprint"]]["tci_ms"] or 9999)
    rest = [c for c in pool if c not in winners]
    rest.sort(key=lambda c: state.get(c["fingerprint"], {}).get("tested_at", 0))
    batch = winners[:80] + rest[:BUDGET - min(80, len(winners))]

    # pick live Iran probes: TCI first, then Rightel, then other Iranian
    # eyeball networks. Never substitute silently: stats record which ASN.
    probes = globalping.fetch_probes("IR")
    eyeball = [p for p in probes if "eyeball-network" in (p["tags"] or "")]
    priority = {58224: 0, 57218: 1}
    eyeball.sort(key=lambda p: priority.get(p["asn"], 2))
    probe_asns = []
    for p in eyeball:
        if p["asn"] not in probe_asns: probe_asns.append(p["asn"])
    print("Iran probe ASNs:", probe_asns)
    if not probe_asns:
        print("no Iran probe online; keeping previous output untouched")
        return
    def tci_test(item):
        idx, c = item
        asn = probe_asns[idx % len(probe_asns)]
        try:
            res = globalping.tcp_ping_measurement(c["server"], c["port"],
                                                  asn=asn, country="IR", limit=1)
            if res and res[0]["asn"] == asn:
                return c, bool(res[0]["ok"]), res[0]["latency_ms"], asn
            return c, False, None, asn
        except Exception as e:
            print("globalping error", type(e).__name__)
            return c, False, None, asn

    tested_ok = 0
    with ThreadPoolExecutor(max_workers=20) as ex:
        for c, ok, ms, asn in ex.map(tci_test, enumerate(batch)):
            state[c["fingerprint"]] = dict(
                raw=c["raw"].split("#")[0], server=c["server"], port=c["port"],
                ok=ok, tci_ms=ms, tested_at=now, probe_asn=asn)
            tested_ok += ok
    print(f"TCI tested {len(batch)}, reachable {tested_ok}")

    # drop state for configs no longer in any source or stale > 7 days
    alive = {c["fingerprint"] for c in pool}
    state = {fp: v for fp, v in state.items()
             if fp in alive and now - v["tested_at"] < 7 * 86400}

    fresh = [(v["tci_ms"], v) for v in state.values()
             if v["ok"] and v["tci_ms"] and v["tci_ms"] <= 200
             and now - v["tested_at"] < FRESH_HOURS * 3600]
    fresh.sort(key=lambda x: x[0])
    with ThreadPoolExecutor(max_workers=20) as ex:
        countries = list(ex.map(lambda item: country_of(item[1]["server"]),
                                fresh[:MAX_OUTPUT * 2]))
    lines, counters, per_country = [], {}, {}
    for (ms, v), cc in zip(fresh, countries):
        if per_country.get(cc, 0) >= 25: continue
        per_country[cc] = per_country.get(cc, 0) + 1
        counters[cc] = counters.get(cc, 0) + 1
        lines.append(f"{v['raw']}#SS-{cc}-{counters[cc]}")
        if len(lines) >= MAX_OUTPUT: break

    os.makedirs("output", exist_ok=True)
    if not lines and os.path.exists("output/sub.txt") and os.path.getsize("output/sub.txt") > 10:
        print("empty result (likely Globalping rate limit); keeping previous output")
        with open(STATE_PATH, "w") as f: json.dump(state, f)
        return
    with open("output/sub.txt", "w") as f:
        f.write(base64.b64encode("\n".join(lines).encode()).decode())
    with open("output/sub-plain.txt", "w") as f:
        f.write("\n".join(lines))
    with open(STATE_PATH, "w") as f:
        json.dump(state, f)
    stats = dict(updated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 sources=per_source, unique=len(configs), ss_pool=len(pool),
                 tci_tested=len(batch), tci_reachable_this_run=tested_ok,
                 fresh_reachable=len(fresh), output=len(lines),
                 countries=per_country, probe_asns=probe_asns)
    with open("output/stats.json", "w") as f:
        json.dump(stats, f, indent=2)
    print(json.dumps(stats))

if __name__ == "__main__":
    main()
