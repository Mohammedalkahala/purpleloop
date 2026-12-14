# `attack_write.py` — authorized Modbus setpoint-write exercise

A tiny Modbus/TCP client that pins a holding register to a chosen value for a hold period, rewriting
it on an interval so the setpoint stays put. It stands in for an attacker (or a rogue engineering
station) that can reach TCP/502 and issue writes. **Only run it against a PLC you own or are
explicitly authorized to test.**

Register map used by the lab PLC simulator: `0 = sp_rpm` (pump speed setpoint), `1 = sp_valve`,
`2 = mode`. The exercises below write register 0.

## The plant: PLC simulator and HMI poller

Two small programs stand up a self-contained Modbus plant to test against, so you do not need real
hardware:

- **`plc_sim.py`** — a booster-pump-station PLC simulator (pymodbus 3.16 `SimDevice`). Holding
  registers 0–2 are operator setpoints (`sp_rpm`, `sp_valve`, `mode`); 10–14 are process values
  (`level_cm`, `pump_rpm`, `discharge_kpa`, `flow_lpm`, `valve_pct`) advanced once a second by a small
  physics routine. Listens on Modbus/TCP 502.
  ```sh
  python3 -m venv venv && venv/bin/pip install 'pymodbus>=3,<4'
  venv/bin/python plc_sim.py 502          # binds :502 (needs CAP_NET_BIND_SERVICE or root)
  ```
- **`hmi_poller.py`** — the normal operator: reads all registers once a second (FC3) and makes an
  in-band setpoint change about every 20 minutes. This is the known-good source the Wazuh rules learn
  to trust — its address is what you put in the `HMI_IP` placeholder.
  ```sh
  venv/bin/python hmi_poller.py PLC_IP 502 1200   # <PLC host> <port> <change-interval seconds>
  ```

Run the PLC and the HMI on **separate hosts** so their source IPs differ, let the HMI poll for a
baseline period, then train the envelope on that history (`../sensor/envelope.py`).

### As services
`plc-sim.service` and `hmi-poller.service` run them hardened under dedicated `plc` / `hmi` users (the
PLC keeps only `CAP_NET_BIND_SERVICE` for port 502; both set `ProtectSystem=strict`, `ProtectHome`,
`PrivateTmp`, `NoNewPrivileges`). Set `PLC_IP` in `hmi-poller.service`'s `ExecStart` before enabling.

## Setup (on the test host)

```sh
python3 -m venv venv
venv/bin/pip install 'pymodbus>=3,<4'
```

## Attack A — out-of-band setpoint (should trip the envelope)

Drive the pump setpoint far below its normal range and hold it for 3 minutes:

```sh
venv/bin/python attack_write.py PLC_IP 502 1100:180
```

Expected: `100542` (unauthorized write, level 10) within about a second of the first write — one per
write — and, once the process has sat outside its band for the 30 s persistence window, `100543`
(level 13) naming the source IP, one per breached tag, with no frequency-based repeats.

## Attack B — in-band setpoint (should NOT trip the envelope)

Nudge the setpoint to values that stay inside the learned band:

```sh
venv/bin/python attack_write.py PLC_IP 502 1430:120 1440:120
```

Expected: `100542` on the writes (the source still is not the HMI), but **zero** `historian_envelope`
and so **no** `100543` — the process never leaves its band. This is the honest limit of the envelope:
a careful attacker who stays in-band is caught only by the source of the write, not by the band.

## Options

```
attack_write.py HOST [PORT] VALUE:HOLD [VALUE:HOLD ...] [--register N] [--unit N] [--interval S]
```

- `VALUE:HOLD` — register value and how many seconds to hold it; repeat for multiple phases.
- `--register` (default 0), `--unit` (default 1), `--interval` (default 5 s between rewrites).

Every write prints its UTC timestamp so you can line the exercise up against the Wazuh alerts.

## Cleanup

The register stays at the last value written until something else writes it. Restore the normal
setpoint from the HMI (or write the normal value yourself) when you are done.
