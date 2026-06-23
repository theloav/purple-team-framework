# Adding an Adversary Profile

Adversary profiles define which ATT&CK techniques a threat actor exercises during a simulation run. PTF loads these YAML files from `adversary_profiles/` and uses them to build a Caldera adversary + operation.

---

## How Caldera Abilities Map to ATT&CK Techniques

Caldera organizes its atomic simulation steps as **abilities**. Each ability:
- Has a unique `ability_id` (UUID)
- Maps to one ATT&CK `technique_id` (e.g., `T1059.001`)
- Contains platform-specific commands (PowerShell, bash, etc.)

When PTF uploads your profile, it:
1. Calls `GET /api/v2/abilities` to list all available abilities
2. For each technique in your profile, finds a matching ability by `technique_id`
3. Assembles these into a Caldera adversary with an ordered execution list

### Finding Available Ability IDs

```bash
# List all abilities Caldera knows about
ptf profiles list

# Or query Caldera directly
curl -H "KEY: ADMIN123" http://localhost:8888/api/v2/abilities | \
  python3 -c "import json,sys; [print(a['technique_id'], a['name']) for a in json.load(sys.stdin)]"
```

The `caldera_ability_search` field is a human-readable hint for matching — PTF uses `technique_id` as the primary matching key.

---

## Profile YAML Format

```yaml
name: My Custom Threat Actor               # Human-readable profile name
description: >                              # Multi-line description
  What this profile simulates and why.
threat_actor: MyActor                       # Used in report filenames and summaries
caldera_profile_id: null                    # Populated at runtime — leave as null

techniques:
  - id: T1566.001                           # ATT&CK technique ID (exact match)
    name: Spearphishing Attachment          # Human-readable name (for reports)
    tactic: initial_access                  # Tactic name (used for grouping)
    caldera_ability_search: "spearphishing" # Hint for ability matching

  - id: T1059.001
    name: PowerShell
    tactic: execution
    caldera_ability_search: "powershell encoded"

  - id: T1003.001
    name: LSASS Memory Dump
    tactic: credential_access
    caldera_ability_search: "lsass dump"
```

### Supported Tactic Values

Use these exact strings in the `tactic` field:

| Tactic | MITRE ID |
|--------|----------|
| `initial_access` | TA0001 |
| `execution` | TA0002 |
| `persistence` | TA0003 |
| `privilege_escalation` | TA0004 |
| `defense_evasion` | TA0005 |
| `credential_access` | TA0006 |
| `discovery` | TA0007 |
| `lateral_movement` | TA0008 |
| `collection` | TA0009 |
| `command_and_control` | TA0011 |
| `exfiltration` | TA0010 |
| `impact` | TA0040 |

---

## Full Example: APT41 Profile

Create `adversary_profiles/apt41_double_dragon.yml`:

```yaml
name: APT41 Double Dragon
description: >
  Simulates the dual espionage-and-financial crime TTPs attributed to APT41
  (Double Dragon), a Chinese state-sponsored group known for targeting healthcare,
  telecom, and financial sectors. Techniques reflect both espionage objectives
  and opportunistic financially motivated attacks.
threat_actor: APT41
caldera_profile_id: null

techniques:
  - id: T1190
    name: Exploit Public-Facing Application
    tactic: initial_access
    caldera_ability_search: "exploit public facing"

  - id: T1505.003
    name: Web Shell
    tactic: persistence
    caldera_ability_search: "web shell"

  - id: T1059.001
    name: PowerShell
    tactic: execution
    caldera_ability_search: "powershell"

  - id: T1027
    name: Obfuscated Files or Information
    tactic: defense_evasion
    caldera_ability_search: "obfuscation"

  - id: T1003.001
    name: LSASS Memory
    tactic: credential_access
    caldera_ability_search: "lsass"

  - id: T1018
    name: Remote System Discovery
    tactic: discovery
    caldera_ability_search: "network scan"

  - id: T1021.001
    name: Remote Desktop Protocol
    tactic: lateral_movement
    caldera_ability_search: "rdp"

  - id: T1041
    name: Exfiltration Over C2 Channel
    tactic: exfiltration
    caldera_ability_search: "exfil"
```

### Test the profile loads correctly

```bash
ptf profiles list
# Should show apt41_double_dragon in the table

ptf run --profile apt41_double_dragon --dry-run
# Shows the full plan without executing
```

---

## Tips for Building Realistic Profiles

1. **Reference threat intelligence**: Use ATT&CK Group pages (e.g., `https://attack.mitre.org/groups/G0096/` for APT41) to find documented techniques.

2. **Order matters**: Caldera runs abilities in the order listed. Build a realistic kill chain: initial access → execution → persistence → lateral movement → exfiltration.

3. **Include both parent and sub-techniques**: If you want to test `T1059` broadly, add `T1059.001` (PowerShell), `T1059.003` (cmd), etc. as separate entries.

4. **Match to existing detection rules**: Cross-reference your techniques against `detection_rules/` to know which ones have coverage gaps upfront.

5. **Caldera ability availability**: Not all ATT&CK techniques have Caldera abilities. Check with `ptf profiles list` or browse the Caldera web UI at http://localhost:8888.
