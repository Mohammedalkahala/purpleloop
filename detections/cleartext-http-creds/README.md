# Detection #4: Unencrypted HTTP credentials to an internal server

| | |
|---|---|
| **Source** | PurpleLoop hunt H-0001, "Network hygiene baseline" (2026-12-09). A hunt for our own weaknesses, run with the Agentic Threat Hunting Framework (LOCK pattern). No attacker was found; this detection is what the hunt kept. |
| **Behaviour** | A client sends HTTP Basic credentials over plain HTTP to a server on a private address. Anyone on the path can read the password, and Basic credentials are often directory credentials. |
| **MITRE ATT&CK** | T1040 (Network Sniffing: what the weakness enables), T1552 (Unsecured Credentials) |
| **Telemetry** | Suricata EVE `alert` records from the firewall sensor, ET Open signature 2006380, shipped by the firewall's Wazuh agent |
| **Test target** | Live traffic found by the hunt, plus `sim/simulate.sh` from a host in another zone |
| **Provenance** | Rules and simulation drafted with AI, reviewed by a human; validation status is in the grade table below |
| **Status** | PROPOSED. Not deployed, not yet run through `wazuh-logtest` |

## What the hunt found

The sensor had been raising this signature about 280 times a day for five weeks: one workstation's file-sync client signing in to an internal file share on port 80. Nobody saw it, because it arrives as a level 3 alert among roughly 53,000 other Suricata alerts a month, most of them noise about the lab's own dynamic-DNS name. The data was there; the detection was not.

## Rules

| ID | Level | What it catches | Sigma |
|---|---|---|---|
| 100530 | 8 | One request with Basic credentials over HTTP to a private address | `sigma/suricata_basic_auth_cleartext_internal.yml` |
| 100531 | 10 (temporary; intended 12) | The same client doing it to the same server 5 times in 30 minutes: a configured client, not a one-off. Then silent for an hour | (correlation) |

Rule file: `wazuh/cleartext-http-creds_rules.xml`. Both rules are children of the stock Suricata alert rule 86601.

## The simulation (`sim/simulate.sh`): safe by design

- Sends GET requests with fixed dummy credentials (`plsim-user`). No real account, nothing uploaded, nothing changed on the target.
- Refuses any target that is not a private address.
- The request has to cross the firewall sensor, so run it from a host in a different zone from the target.

**Honest limits:**
- The rule depends on one vendor signature. If the ET ruleset is off, or the signature is disabled, the rule is blind.
- The sensor only sees traffic that crosses the firewall. Cleartext credentials between two hosts in the same zone never reach it.
- Basic auth only. Form logins over HTTP, FTP, Telnet and plain LDAP binds are separate signatures and are not covered yet.
- The alert carries no payload, so it cannot say which account was exposed. That is deliberate: the SIEM should not store the credential.

## Grade (receipts)

| Date | Target | Expected | Result | Grade |
|---|---|---|---|---|
| | `wazuh-logtest` with `wazuh/logtest-sample.json` | 100530, level 8 | | |
| | Live traffic after deploy, first hour | 100530 about 12 an hour; 100531 once, then once an hour | | |
| | `simulate.sh <target> 1` | 100530 x1, no 100531 | | |
| | `simulate.sh <target> 6` | 100530 x6, 100531 x1 | | |
| | Same request to a public address | nothing | | |

## Before deploy (to confirm with `wazuh-logtest`)

1. Paste the one line in `wazuh/logtest-sample.json`. Phase 3 should show 86601 without the new rules, and 100530 with them.
2. Check that no other child of 86601 claims the event first.
3. `same_field` on `src_ip` and `dest_ip` is the assumption in 100531. If it does not correlate, the fallback is `<same_srcip />` and `<same_dstip />`.

## Deploy (Mohammed; follows `deploy.sh`)

1. Add the `<group>` block from `wazuh/cleartext-http-creds_rules.xml` to the master `rules/local_rules.xml`.
2. `purpleloop lint`
3. `./deploy.sh` (copies the master to the manager, validates, restarts, rolls back on failure).

Note: the manager emails at level 12 and up. 100531 is staged at level 10 for the before/after capture so the known, unfixed client does not send up to 24 emails a day. Raise it to 12 once the client is fixed.

## False positives and tuning

- **Legacy devices** with HTTP-only management pages (printers, cameras, UPS cards). Allow-list by destination with a level 0 child rule.
- **Health checks** that send a fixed low-value credential. Allow-list by source and destination.
- A hit is a hygiene finding first. It becomes a security event if the source is a host that should not be talking to that server at all.

## Beyond the first rule

- Same pattern for the other cleartext-credential signatures once they are enabled and seen: HTTP form passwords, FTP, Telnet, plain LDAP binds.
- A companion tuning rule for the dynamic-DNS noise, so the next finding is not buried the same way.

## Undo

- Rules: remove the `cleartext_http_creds` group from `local_rules.xml` and run `./deploy.sh`.
- Simulation: nothing to clean up.
