# Adding a Detection Rule

Detection rules are stored as `.ndjson` files in `detection_rules/` and loaded into Elastic/Kibana via `ptf rules load`. Each file contains one Elastic detection rule in the Kibana export format.

---

## How PTF Correlates Rules to Techniques

The alert correlation pipeline works as follows:

1. **Tags array** — each rule must include the ATT&CK technique ID in its `tags` array (e.g., `"T1059.001"`)
2. **Alert polling** — after a simulation, `AlertPoller` queries the alerts index filtering on `kibana.alert.rule.tags`
3. **Technique matching** — if any alert's tags contain the technique ID being checked, the technique is marked `detection_fired=True`

**Critical**: include the exact technique ID as a tag. Without it, PTF cannot correlate the alert to the technique.

```json
"tags": ["ATT&CK", "T1059.001", "Execution", "Windows"]
//                  ^^^^^^^^^^^ must be present
```

---

## EQL vs KQL — When to Use Each

| Query Language | Best For | Example Use Case |
|----------------|----------|------------------|
| **EQL** (Event Query Language) | Process/file/network event sequences | Detecting malicious process spawning, lateral movement chains |
| **KQL** (Kibana Query Language) | Log-based detection, threshold rules | Authentication failures, Windows event log analysis |

**Use EQL** when you need:
- Process relationship queries (`process.parent.name`)
- Network event correlation (`network where destination.bytes > X`)
- Registry change detection (`registry where event.type == "change"`)

**Use KQL** when you need:
- Simple field-value matching across any log source
- Threshold-based rules (N events from same IP)
- Authentication log analysis (Windows Event ID 4625)

---

## Rule NDJSON Format

Each `.ndjson` file is a single line of JSON (the Kibana detection rule export format):

```json
{
  "rule_id": "unique-uuid-here",
  "name": "T1234.001 - Short Descriptive Name",
  "description": "Detailed description of what this detects and why it matters.",
  "risk_score": 73,
  "severity": "high",
  "type": "eql",
  "language": "eql",
  "query": "process where process.name == \"evil.exe\"",
  "tags": ["ATT&CK", "T1234.001", "TacticName", "Platform"],
  "enabled": true,
  "interval": "5m",
  "from": "now-6m",
  "max_signals": 100,
  "threat": [
    {
      "framework": "MITRE ATT&CK",
      "tactic": {
        "id": "TA0002",
        "name": "Execution",
        "reference": "https://attack.mitre.org/tactics/TA0002/"
      },
      "technique": [
        {
          "id": "T1234",
          "name": "Parent Technique Name",
          "reference": "https://attack.mitre.org/techniques/T1234/",
          "subtechnique": [
            {
              "id": "T1234.001",
              "name": "Sub-technique Name",
              "reference": "https://attack.mitre.org/techniques/T1234/001/"
            }
          ]
        }
      ]
    }
  ],
  "author": ["Your Name"],
  "license": "Apache-2.0"
}
```

### Risk Score and Severity Guidelines

| Severity | Risk Score Range | When to Use |
|----------|-----------------|-------------|
| `critical` | 90–100 | Direct code execution, credential dumping, ransomware impact |
| `high` | 70–89 | Persistence, privilege escalation, lateral movement |
| `medium` | 40–69 | Discovery, suspicious but potentially legitimate activity |
| `low` | 1–39 | Informational alerts, policy violations |

---

## Full Example: T1055.001 DLL Injection

Create `detection_rules/privilege_escalation/T1055_001_dll_injection.ndjson`:

```json
{"rule_id":"f7a8b9c0-d1e2-3456-fabc-012345678901","name":"T1055.001 - DLL Injection via CreateRemoteThread","description":"Detects process injection via CreateRemoteThread API. Adversaries inject malicious DLLs into legitimate processes to execute code in the context of trusted processes, bypassing process-based detections and inheriting the target's privileges.","risk_score":85,"severity":"high","type":"eql","language":"eql","query":"process where event.type == \"start\" and process.Ext.api.name : \"CreateRemoteThread\" and not process.name : (\"svchost.exe\") and target.process.name : (\"explorer.exe\", \"lsass.exe\", \"winlogon.exe\", \"csrss.exe\")","tags":["ATT&CK","T1055.001","T1055","Privilege Escalation","Defense Evasion","Windows","Process Injection"],"enabled":true,"interval":"5m","from":"now-6m","max_signals":100,"threat":[{"framework":"MITRE ATT&CK","tactic":{"id":"TA0004","name":"Privilege Escalation","reference":"https://attack.mitre.org/tactics/TA0004/"},"technique":[{"id":"T1055","name":"Process Injection","reference":"https://attack.mitre.org/techniques/T1055/","subtechnique":[{"id":"T1055.001","name":"DLL Injection","reference":"https://attack.mitre.org/techniques/T1055/001/"}]}]}],"author":["PTF"],"license":"Apache-2.0"}
```

### Directory Structure Convention

Place rules under the correct tactic subdirectory:

```
detection_rules/
├── initial_access/         # TA0001
├── execution/              # TA0002
├── persistence/            # TA0003
├── privilege_escalation/   # TA0004
├── defense_evasion/        # TA0005
├── credential_access/      # TA0006
├── discovery/              # TA0007
├── lateral_movement/       # TA0008
├── collection/             # TA0009
├── command_and_control/    # TA0011
├── exfiltration/           # TA0010
└── impact/                 # TA0040
```

---

## Loading and Testing Your Rule

```bash
# Load only the new rule file
ptf rules load --rules-dir detection_rules/

# Verify it appears in Kibana
ptf rules list

# Test it fires during a simulation
# 1. Add the technique to an adversary profile
# 2. Run: ptf run --profile my_profile --alert-wait 120
# 3. Check the report — the technique should show detection_fired=True
```

### Testing a Rule Fires (Manual)

If you want to test the rule fires before running a full simulation:

1. Open Kibana at http://localhost:5601
2. Navigate to Security → Detection Rules
3. Find your rule and click "Run rule manually"
4. Or inject a synthetic event via the Elastic API that matches your query
5. Check Security → Alerts for the fired alert

---

## Common Mistakes

1. **Missing technique ID in tags** — rule loads but PTF can't correlate it
2. **Wrong `from` window** — if `interval: 5m` and `from: now-10m` there's a 5m gap; use `from: now-6m`
3. **EQL query syntax errors** — test in Kibana Dev Tools (`POST /api/detection_engine/index/_search`)
4. **Duplicate `rule_id`** — use a unique UUID for each rule (generate with `python3 -c "import uuid; print(uuid.uuid4())"`)
5. **Parent technique missing subtechnique** — the `threat[].technique[].subtechnique[]` nesting must be complete
