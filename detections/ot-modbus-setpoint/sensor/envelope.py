"""Tier 1 historian envelope applied to the live historian: train on normal history, then watch."""
import json, sqlite3, sys, time

MARGIN, PERSIST_S = 0.05, 30                # same rules as Tier 1: 5% margin, 30 s persistence
PROCESS_TAGS = ["level_cm", "pump_rpm", "discharge_kpa", "flow_lpm", "valve_pct"]

def train(db, start, end, out, screen=()):
    env = {}
    mid = (start + end) / 2
    for tag in PROCESS_TAGS:
        lo, hi = db.execute("SELECT MIN(value), MAX(value) FROM points WHERE tag=? AND ts BETWEEN ? AND ?",
                            (tag, start, end)).fetchone()
        a = db.execute("SELECT MIN(value), MAX(value) FROM points WHERE tag=? AND ts BETWEEN ? AND ?", (tag, start, mid)).fetchone()
        b = db.execute("SELECT MIN(value), MAX(value) FROM points WHERE tag=? AND ts BETWEEN ? AND ?", (tag, mid, end)).fetchone()
        span = max(hi - lo, 1)
        drift = max(abs(a[0] - b[0]), abs(a[1] - b[1])) / span   # how far the range moved between halves (info only)
        env[tag] = {"lo": lo - MARGIN * span, "hi": hi + MARGIN * span, "drift": round(drift, 3),
                    "screened": tag in screen}  # screen a tag only after the held-out replay shows it drifts, and disclose it
    json.dump(env, open(out, "w"), indent=2)
    print(json.dumps(env, indent=2))

def watch(db, env, alert_log, since=None):
    out_since, last = {}, since or time.time()
    while True:
        rows = db.execute("SELECT ts, tag, value FROM points WHERE ts > ? ORDER BY ts", (last,)).fetchall()
        for ts, tag, v in rows:
            last = ts
            e = env.get(tag)
            if not e or e["screened"]:
                continue
            if e["lo"] <= v <= e["hi"]:
                out_since.pop(tag, None); continue
            first = out_since.setdefault(tag, ts)
            if ts - first >= PERSIST_S and first != -1:
                w = db.execute("SELECT ts, src, address, value FROM writes WHERE ts <= ? ORDER BY ts DESC LIMIT 1",
                               (ts,)).fetchone()
                alert = {"ot_detector": "historian_envelope", "tag": tag, "value": v,
                         "lo": round(e["lo"], 1), "hi": round(e["hi"], 1), "out_of_band_s": round(ts - first),
                         "breach_start": first, "ts": ts,
                         "last_write": dict(zip(["ts", "src", "address", "value"], w)) if w else None}
                open(alert_log, "a").write(json.dumps(alert) + "\n")
                out_since[tag] = -1          # one alert per excursion; resets when the tag returns to band
        if since:                            # replay mode for testing
            return
        time.sleep(1)

if __name__ == "__main__":
    db = sqlite3.connect(sys.argv[2])
    if sys.argv[1] == "train":               # envelope.py train historian.db START END envelope.json [tag_to_screen ...]
        train(db, float(sys.argv[3]), float(sys.argv[4]), sys.argv[5], sys.argv[6:])
    else:                                    # envelope.py watch historian.db envelope.json /var/log/ot/events.json
        watch(db, json.load(open(sys.argv[3])), sys.argv[4], float(sys.argv[5]) if len(sys.argv) > 5 else None)
