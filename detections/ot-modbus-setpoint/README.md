# Detection: unauthorized Modbus setpoint write + process-envelope breach

| | |
|---|---|
| **Source** | PurpleLoop OT lab, Tier 1 + Tier 2 (2026-12-12 → 2026-12-13). Tier 1 learns a HAI-style process envelope from normal history; Tier 2 proves it against a live Modbus attack day on a PLC simulator. |
| **Behaviour** | A Modbus/TCP write to a PLC holding register (a setpoint) from a source that is not the HMI, and/or a monitored process value that leaves its learned operating band. Together they separate "someone wrote" from "the plant actually moved out of its safe range because of it". |
| **MITRE ATT&CK for ICS** | T1692.001 (unauthorized command/write to a controller), T0836 (Modify Parameter) |
| **Telemetry** | Newline-JSON events on a passive sensor (`/var/log/ot/events.json`), shipped by the sensor's Wazuh agent. Produced by Zeek 8.0 + ICSNPP-Modbus → `historian.py` (write events + a historian time series) → `envelope.py` (band-breach events). No agent or change on the PLC or HMI. |
| **Test target** | The lab PLC simulator, driven by `sim/attack_write.py` from a host in another zone. |
| **Provenance** | Rules, sensor scripts and simulation built in the lab with AI assistance, reviewed by a human. |
| **Status** | VALIDATED in the lab (see receipts). IPs in the rules are placeholders — set `HMI_IP` before deploy. |

## The idea

A Modbus master can write any register; the protocol has no authentication, so "who wrote this
setpoint" is not in the PLC. Two independent signals, from passively-observed traffic, recover it:

1. **Source of the write.** Every Modbus write is one `modbus_write` event carrying the writer's IP.
   Anything that is not the HMI is suspicious on its own (rule **100542**).
2. **Effect on the process.** A *HAI-style envelope* — a learned min/max band per process tag — flags
   a value that sits outside its band past a persistence window (rule **100541**). Band breaches are
   attributed to the most recent writer, so a breach caused by a non-HMI write escalates (rule
   **100543**, level 13), while the same breach after a legitimate HMI change stays at level 12.

Neither generic network control caught the attack in the lab (see *Controls that did not fire*); the
value is in combining cheap, passive OT-specific signals.

## Layout

```
ot-modbus-setpoint/
├── README.md                     this file
├── tier1/
│   ├── README.md                      benchmark the envelope method on the public HAI 21.03 dataset
│   └── analyze.py                     (delivered separately; see tier1/README.md)
├── wazuh/
│   ├── ot-modbus-setpoint_rules.xml   rules 100540-100543 (set HMI_IP before deploy)
│   └── logtest-samples.json           five wazuh-logtest lines (substitute the *_IP tokens)
├── sensor/
│   ├── zeek-icsnpp-modbus-setup.md    passive Zeek 8 + ICSNPP-Modbus sensor
│   ├── historian.py                   tails modbus_detailed.log → time series + write events
│   ├── envelope.py                    train the band from history, then watch the live series
│   └── ot-envelope-watch.service      systemd unit for the watcher (reads the DB read-only)
└── sim/
    ├── plc_sim.py                     booster-pump PLC simulator (Modbus/TCP 502)
    ├── plc-sim.service                hardened unit for the simulator
    ├── hmi_poller.py                  normal HMI: 1 s polling, in-band setpoint change ~every 20 min
    ├── hmi-poller.service             hardened unit for the poller (set PLC_IP)
    ├── attack_write.py                authorized Modbus setpoint-write exercise
    └── README.md                      the plant, plus how to run Attack A and Attack B
```

## Rules

| ID | Level | Fires on | MITRE |
|---|---|---|---|
| 100540 | 3 | any decoded OT detector event (parent; quiet) | — |
| 100541 | 12 | a process tag outside its learned band past the persistence window | T0836 |
| 100542 | 10 | a Modbus write whose source is **not** the HMI | T1692.001 |
| 100543 | 13 | an envelope breach whose **most recent write** came from a non-HMI source | T1692.001 + T0836 |

`100542`/`100543` test the source against the `HMI_IP` placeholder — set it to your HMI's address as
an anchored regex (see the comment in the rules file). Rule file:
`wazuh/ot-modbus-setpoint_rules.xml`.

## Tier 1 — the learned envelope

- **Baseline:** 31.8 h of normal operation, **913,696** data points across 8 Modbus registers at
  about 1 Hz, 0 gaps over 10 s. All writes in the baseline came from the HMI.
- **Validation:** an 80/20 time split, train on the first 80 %, replay the held-out 20 % through the
  watcher: **0 false positives** on all five process tags. No tag needed screening.
- **Learned bands** (`envelope.py train`, 5 % margin on the observed min/max):

  | Tag | lo | hi |
  |---|---|---|
  | level_cm | -25.0 | 525.0 |
  | pump_rpm | 1426.3 | 1573.7 |
  | discharge_kpa | 363.2 | 446.8 |
  | flow_lpm | 259.1 | 345.9 |
  | valve_pct | 54.5 | 64.5 |

### Honest limit: `level_cm` is a blind spot

`level_cm` stays in the model but **cannot alert**: its learned band (−25…525) is wider than the
process's own hard limits (0…500), because tank level is an integral of flow and spends time clamped
at its bounds during normal operation. An attack visible only in tank level would not trip the
envelope. It is kept (not screened) and disclosed rather than hidden. The lesson: an envelope is only
as good as the physics of each tag; integrating/clamped tags need a different check.

## Tier 2 — live attack day (2026-12-13)

Run against the live plant with the sensor, historian and watcher running and the Wazuh rules
deployed. Times are seconds from the attacker's first write.

### Attack A — out-of-band setpoint (`sim/attack_write.py PLC_IP 502 1100:180`)

Pump setpoint forced to 1100 (normal band floor ≈ 1426) and held.

| Signal | When | Result |
|---|---|---|
| `100542` unauthorized write (L10) | **+1 s** | fired on every write (25 writes in the window), naming the attacker source |
| envelope breach event (`historian_envelope`) | **+32 s** | pump_rpm/discharge_kpa/flow_lpm left band after the 30 s persistence window |
| `100543` escalation (L13) | **+69 s** | **3 alerts, one per breached tag**, each naming the non-HMI source; **no frequency repeats** |
| `100541` standalone (L12) | — | **0** — every breach escalated to 100543 because the last writer was the attacker |

Lowest pump_rpm reached ≈ 1090. The plant did **not** self-recover when the attacker stopped — the
setpoint stayed pinned until the HMI wrote a normal value. (~37 s of the +69 s to 100543 is the agent
→ manager shipping/analysis of `events.json`, i.e. pipeline latency, not rule latency.)

### Attack B — in-band setpoint (`sim/attack_write.py PLC_IP 502 1430:120 1440:120`)

Setpoint nudged to 1430 then 1440, both inside the learned band.

- `100542` fired on the writes (source still not the HMI).
- **Zero** `historian_envelope`, so **no** `100543`.

One line: *an in-band setpoint change from a non-HMI source raised zero envelope alerts and was caught
only by its source — the band alone is blind to a careful attacker.*

### Controls that did not fire

Suricata raised **0** alerts for the attacker ⇄ PLC Modbus flow, and the firewall logged the traffic
only as a PASS (via a deliberately opened rule for the exercise). Neither generic control flagged it;
only the OT rules here did.

## Deploy

1. In `wazuh/ot-modbus-setpoint_rules.xml`, replace the `HMI_IP` placeholder in rules 100542 and
   100543 with your HMI's source address (anchored regex).
2. Validate with `wazuh-logtest` using `wazuh/logtest-samples.json` — first substitute the
   `HMI_IP` / `ATTACKER_IP` / `PLC_IP` tokens in the samples to match what you set in the rules.
   Expected: line 1 → 100540 (L3); line 2 → 100542 (L10); lines 3–4 → 100543 (L13); line 5 → 100541 (L12).
3. Add the `<group>` block to your master `local_rules.xml` and deploy the way the rest of this repo
   does (lint, copy to the manager, restart, roll back on failure).
4. Stand up the sensor (`sensor/zeek-icsnpp-modbus-setup.md`), run `historian.py`, train the envelope
   once on a clean baseline, then enable `ot-envelope-watch.service`.

### Validate the end to end

Run `sim/attack_write.py` (see `sim/README.md`) for Attack A and Attack B and confirm the alert
pattern above.

## Tuning and limits

- **Set `HMI_IP` correctly.** If more than one station legitimately writes, list them all; every other
  source is treated as unauthorized. A spoofed source IP would defeat the source check — 100541 still
  fires on the physical effect.
- **`level_cm` blind spot** (above): integrating/clamped tags need a rate or model check, not a band.
- **In-band attacks** (Attack B) are invisible to the envelope by design; they rely on the source
  signal. Tighter bands trade this against false positives.
- **Persistence window** is 30 s: a brief transient below the band (noise) will not alert, but a very
  fast transient attack that returns to band inside 30 s is missed.
- **One alert per excursion**: the watcher does not re-alert until the tag returns to band, to avoid
  flooding.

## Undo

- Rules: remove the `ot,modbus` group from `local_rules.xml` and redeploy.
- Sensor: `systemctl disable --now ot-envelope-watch`; stop `historian.py`; the Zeek analyzer and the
  SQLite DB can be left in place or removed. Nothing here ever writes to the PLC except the operator-run
  `sim/` exercise.
