# Detection #3 — ClickFix / paste-and-run (Red Canary "Malicious Copy and Paste")

Rebuilt from a public threat report, reproduced safely in the lab, and graded against the
attack that triggers it — same method as Detection #2 (Huntress rogue ScreenConnect).

- **Source:** Red Canary, *Malicious Copy and Paste* (Threat Detection Report technique;
  Red Canary's internal term is "paste and run"). Also tracked as ClickFix / fakeCAPTCHA.
  https://redcanary.com/threat-detection-report/techniques/malicious-copy-and-paste/
- **ATT&CK:** T1204.004 (Malicious Copy and Paste), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer)

## The technique

A victim is socially engineered by a fake CAPTCHA / "fix this error" / "verify you're human"
page to open the Windows **Run dialog** (Win+R), **paste** a command the page silently copied
to their clipboard, and press **Enter**. Payloads seen in the wild include LummaC2, NetSupport
Manager, and Remcos.

Two forensic artifacts fall out of this, and the rules key on both:

1. **RunMRU registry write** — explorer.exe records the pasted command in
   `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` (the Run dialog's last-26
   history). Sysmon **EventID 13**.
2. **explorer-spawned interpreter** — the pasted command runs as a **child of explorer.exe**
   (powershell / cmd / mshta / curl…). Sysmon **EventID 1**.

## Rules (`wazuh/local_rules.xml`)

| ID | Level | Fires on |
|----|-------|----------|
| 100520 | 8  | explorer.exe → PowerShell (moderate; "Open PowerShell here" also hits this) |
| 100521 | 8  | explorer.exe → cmd / mshta / wscript / curl / rundll32 / regsvr32 / certutil |
| 100522 | 12 | **explorer-spawned interpreter with download/encoded args** (high confidence) |
| 100523 | 10 | **suspicious command written to RunMRU** (the paste artifact) |
| 100524 | 13 | **correlation**: RunMRU artifact → interpreter execution on the same host (critical) |
| 100525 | 10 | no-Sysmon: Security 4688 explorer-spawned interpreter with bad args |
| 100526 | 10 | no-Sysmon: PowerShell 4104 download-and-execute cradle |

Design notes:
- 100520/100521 are deliberately low (level 8) because launching a shell from Explorer is
  sometimes benign. The real alerting comes from **bad args (100522)**, the **RunMRU paste
  artifact (100523)**, and the **correlation (100524)**.
- Backslashes in eventchannel data are stored doubled, so the regexes use `\\+` and are
  case-insensitive (pcre2) — same lesson as Detection #2.
- `<if_sid>` anchors to the Sysmon base rules 61603 (EID 1) and 61615 (EID 13) so built-in
  rules don't claim the event first.

## Deploy

```bash
# on the loop VM
cp -r clickfix-paste-run ~/purpleloop/detections/
cat detections/clickfix-paste-run/wazuh/clickfix-paste-run_rules.xml >> rules/local_rules.xml   # or merge by hand
cd ~/purpleloop && ./deploy.sh
```

## Test & grade

1. Snapshot the Windows test VM (office01 / office02).
2. Run the simulation **on the Windows VM's interactive console** (not over SSH — it drives the
   real Run dialog with SendKeys, so it needs a desktop session; keep hands off the keyboard):
   ```powershell
   .\sim\simulate.ps1          # all variants via the real Run dialog
   ```
   For the RunMRU rule (100523), Sysmon must watch RunMRU first — apply
   `sysmon/sysmon-clickfix-runmru.xml` and reload Sysmon. The explorer-parent rules
   (100520–100522) need no Sysmon change.
3. In Wazuh → Discover, query:
   ```
   rule.groups:clickfix
   ```
   or `rule.id:(100520 OR 100521 OR 100522 OR 100523 OR 100524 OR 100525 OR 100526)`
4. Grade: `purpleloop grade`. **Expected PASS:** 100523 (RunMRU) + 100522 (bad args) + 100524 (correlation critical).

## Robustness variants (and what should catch each)

| Variant | Simulated? | Caught by |
|---|---|---|
| PowerShell, hidden, encoded-style | yes (`-Variant ps`) | 100520 → 100522, 100523, 100524 |
| PowerShell download cradle (iwr) | yes (`-Variant iwr`) | 100520 → 100522, 100523, 100524 |
| cmd + curl | yes (`-Variant cmd`) | 100521 → 100522, 100523, 100524 |
| mshta | yes (`-Variant mshta`) | 100521 → 100522, 100523, 100524 |
| **FileFix** (File Explorer address bar) | no | 100520/100521/100522 (still explorer-parented); **RunMRU not written** — address bar uses `typedPaths`, a follow-up rule |
| **Windows Terminal direct paste** | no (documented) | only 100526 (4104), and only if Script Block Logging is on — **known gap** |

## Honest gaps

- **Windows Terminal variant** pastes straight into an open PowerShell tab: no Run dialog, no
  RunMRU, often no useful command-line args. Only Script Block Logging (100526) can see it.
  This mirrors Red Canary's point that adversaries actively adapt away from the RunMRU artifact.
- **Obfuscated curl / character-substituted commands** can evade the keyword lists in 100522/100523;
  the explorer-parent rules (100520/100521) still fire at level 8 as a backstop.
- 100520/100521 will have benign false positives ("Open PowerShell window here"); tune by relying
  on 100522/100523/100524 for actioned alerts and adding an allowlist for known admin workflows.
