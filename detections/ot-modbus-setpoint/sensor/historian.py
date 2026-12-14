"""Historian replica: tail Zeek's ICSNPP modbus_detailed.log (JSON) and store register values as a time series."""
import json, os, sqlite3, sys, time

LOG, DB, EVENTS = sys.argv[1], sys.argv[2], sys.argv[3]
# e.g. /opt/zeek/logs/current/modbus_detailed.log  /var/lib/ot/historian.db  /var/log/ot/events.json
TAGS = {0: "sp_rpm", 1: "sp_valve", 2: "mode", 10: "level_cm", 11: "pump_rpm",
        12: "discharge_kpa", 13: "flow_lpm", 14: "valve_pct"}
READS = {"READ_HOLDING_REGISTERS", "READ_INPUT_REGISTERS", 3, 4}
WRITES = {"WRITE_SINGLE_REGISTER", "WRITE_MULTIPLE_REGISTERS", 6, 16}

db = sqlite3.connect(DB)
db.execute("CREATE TABLE IF NOT EXISTS points (ts REAL, tag TEXT, value INTEGER)")
db.execute("CREATE TABLE IF NOT EXISTS writes (ts REAL, src TEXT, dst TEXT, address INTEGER, value INTEGER)")
db.execute("CREATE INDEX IF NOT EXISTS points_tag_ts ON points(tag, ts)")

def handle(r):
    func, addr = r.get("func"), r.get("address")
    if func in READS and r.get("response_values"):
        rows = [(r["ts"], TAGS[addr + i], v) for i, v in enumerate(r["response_values"]) if addr + i in TAGS]
        db.executemany("INSERT INTO points VALUES (?,?,?)", rows)
    elif func in WRITES and r.get("request_values"):
        for i, v in enumerate(r["request_values"]):
            db.execute("INSERT INTO writes VALUES (?,?,?,?,?)",
                       (r["ts"], r.get("id.orig_h"), r.get("id.resp_h"), addr + i, v))
            with open(EVENTS, "a") as ev:          # every write also goes to Wazuh, so it can judge the source
                ev.write(json.dumps({"ot_detector": "modbus_write", "src": r.get("id.orig_h"), "dst": r.get("id.resp_h"),
                                     "address": addr + i, "tag": TAGS.get(addr + i), "value": v, "ts": r["ts"]}) + "\n")

def follow(path):
    while not os.path.exists(path):
        time.sleep(1)
    f, ino = open(path), os.stat(path).st_ino
    f.seek(0, 2)                             # start at the end of the current log
    while True:
        line = f.readline()
        if line:
            yield line; continue
        time.sleep(0.5)
        try:
            if os.stat(path).st_ino != ino:  # zeekctl rotated the log: reopen the new file from its start
                f, ino = open(path), os.stat(path).st_ino
        except FileNotFoundError:
            pass

if __name__ == "__main__":
    lines = open(LOG) if "--backfill" in sys.argv else follow(LOG)
    for n, line in enumerate(lines):
        if line.startswith("{"):
            handle(json.loads(line))
        if n % 50 == 0:
            db.commit()
    db.commit()
