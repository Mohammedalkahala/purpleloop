# Sensor setup: Zeek + ICSNPP-Modbus

The detector needs Modbus transactions as JSON. We get them from **Zeek 8.0** with the
**ICSNPP-Modbus** analyzer, watching a passive copy of the PLC's traffic. Nothing is sent to the
PLC; the sensor only listens.

## 1. Sensor placement

- A dedicated sensor host with two interfaces: one for management (its Wazuh agent ships events from
  here) and one **passive capture** interface that receives a mirror/SPAN copy of the HMI ⇄ PLC link.
- The capture interface is brought up in promiscuous mode with no IP address.
- Because the frames arrive via a span/mirror, their L3/L4 checksums are usually not valid on the copy
  (they were offloaded on the real path). Tell Zeek to ignore them (step 3) or it will drop them.

## 2. Install Zeek 8.0 and the analyzer

Zeek 8.0 from the openSUSE Build Service `security:zeek` repository (pick the build that matches your
distribution). Then install the Modbus analyzer with Zeek's package manager:

```sh
# zkg ships with Zeek 8; refresh and install the ICSNPP Modbus analyzer
zkg refresh
zkg install icsnpp-modbus
```

## 3. Zeek config

In your `local.zeek` (e.g. `/opt/zeek/share/zeek/site/local.zeek`):

```zeek
@load icsnpp-modbus

# Frames arrive on a mirror port, so checksums on the copy are not reliable.
redef ignore_checksums = T;
```

Define the capture interface in `node.cfg` (standalone example):

```ini
[zeek]
type=standalone
host=localhost
interface=<capture-iface>     # the passive mirror interface, no IP
```

Deploy and confirm:

```sh
zeekctl deploy
zeekctl status
```

## 4. What you get

ICSNPP-Modbus writes `modbus_detailed.log` (JSON) under the current log dir
(e.g. `/opt/zeek/logs/current/modbus_detailed.log`). Each Modbus transaction is one line, e.g. a write:

```json
{"ts":1700000000.0,"id.orig_h":"HMI_IP","id.resp_h":"PLC_IP","id.resp_p":502,"unit":1,
 "func":"WRITE_SINGLE_REGISTER","address":0,"quantity":1,"request_values":[1466],"response_values":[1466],"matched":true}
```

`func`, `address`, `request_values`/`response_values` and the endpoints (`id.orig_h`/`id.resp_h`)
are everything the rest of the pipeline needs. The write's **source IP** is `id.orig_h` — that is
what lets the Wazuh rules tell an HMI write from an unauthorized one.

## 5. Feed the historian

`historian.py` (in this folder) tails `modbus_detailed.log` and does two things:

- stores **read responses** of the process registers as a `points` time series in a SQLite DB — this
  is what the envelope trains on and watches;
- for every **write**, appends one `ot_detector="modbus_write"` line to `events.json` (carrying the
  source IP) and records it in a `writes` table so the envelope can attribute a later breach to the
  most recent writer.

```sh
# one long-running process per sensor
historian.py /opt/zeek/logs/current/modbus_detailed.log /var/lib/ot/historian.db /var/log/ot/events.json
# add --backfill to load an already-rotated log from its start instead of tailing
```

`events.json` is the single file the sensor's Wazuh agent collects (as a `json` localfile). Both
`modbus_write` and `historian_envelope` events land there and are classified by the rules in
`../wazuh/`.
