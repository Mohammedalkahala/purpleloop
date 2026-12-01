# Sentinel detections (detection-as-code)

Microsoft Sentinel analytics rules for the PurpleLoop lab, kept as code and
deployed the same way the Wazuh rules are: version-controlled, reviewed, and
pushed by a script.

This is the cloud half of the story — the **same detection engineering
discipline applied to a second platform**. Where `rules/local_rules.xml` +
`deploy.sh` ship detections to Wazuh, `sentinel/rules/*.json` +
`deploy-sentinel.sh` ship them to Microsoft Sentinel.

## Layout

```
sentinel/
  rules/                 # one JSON file per analytics rule (the API body)
    azure-rbac-role-assignment.json
  deploy-sentinel.sh     # pushes every rule to the workspace via the Sentinel REST API
```

## Deploy

Run from Azure Cloud Shell (Bash) or any machine with the `az` CLI logged in to
the lab tenant:

```bash
export SUB="<azure subscription id>"   # az account show --query id -o tsv
export RG="rg-sentinel-lab"
export WS="law-sentinel-lab"
./deploy-sentinel.sh
```

Each rule's ID is derived from its filename, so re-running **updates** the rule
in place rather than creating duplicates — safe to wire into CI.

## Rules

| File | Detects | ATT&CK |
|---|---|---|
| `azure-rbac-role-assignment.json` | A successful Azure RBAC role assignment (privilege grant) in the subscription | Privilege Escalation, Persistence |
| `entra-failed-signin-bruteforce.json` | 5+ failed Entra ID sign-ins for one user in the window (password spray / brute force) | Credential Access (T1110) |
| `azure-logging-setting-deleted.json` | Deletion of an Azure diagnostic/logging setting (telemetry turned off) | Defense Evasion (T1562.008) |

## Data sources

Rules run against logs in the Log Analytics workspace. Current free-to-ingest
connectors:

- **Azure Activity** — subscription control-plane operations (the `AzureActivity` table)
- **Microsoft Entra ID** — sign-in, audit, and risk logs (`SigninLogs`, `AuditLogs`, `RiskyUsers`, `UserRiskEvents`), via a `microsoft.aadiam` diagnostic setting (requires Entra ID P2)

Planned: Microsoft 365 audit (`OfficeActivity`) and Microsoft Defender for
Endpoint (`DeviceProcessEvents`, `DeviceRegistryEvents`) — the latter carries the
Wazuh detections (ClickFix, rogue ScreenConnect) ported into KQL, so the same
attack is caught in both Wazuh and Sentinel.
