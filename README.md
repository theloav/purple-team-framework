# Purple Team Framework

**Full offensive-to-defensive loop: Caldera runs adversary simulations → Elastic fires detections → ATT&CK coverage measured automatically.**

[![CI](https://github.com/theloav/purple-team-framework/actions/workflows/test.yml/badge.svg)](https://github.com/theloav/purple-team-framework/actions/workflows/test.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![ATT&CK](https://img.shields.io/badge/ATT%26CK-v14-red)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

---

## What This Shows

- **Simulate real adversary behavior** — 4 built-in threat actor profiles (APT29, FIN7, Lazarus, Ransomware) covering 30+ ATT&CK techniques
- **Measure actual detection coverage** — not what rules you *have*, but which ones *fire* when the attack runs
- **Find detection gaps automatically** — techniques simulated but not detected are flagged with actionable recommendations
- **Track trends over time** — history.json records every run so you can see which gaps are closing and which are regressions
- **Export to ATT&CK Navigator** — color-coded heatmap (green=detected, red=missed, gray=untested) importable directly

---

## Quick Start

```bash
# 1. Clone and install
git clone https://github.com/theloav/purple-team-framework.git
cd purple-team-framework
pip install -e ".[dev]"

# 2. Start the lab stack (Elasticsearch + Kibana + Caldera)
docker compose -f docker/docker-compose.yml up -d

# 3. Copy config and wait for services
cp .env.example .env
ptf status   # retry until all three show ● ONLINE

# 4. Load detection rules
ptf rules load

# 5. Run a simulation
ptf run --profile apt29_cozy_bear

# 6. View the report
open reports/apt29_*_report.html
```

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      Purple Team Framework                          │
│                                                                     │
│  ┌──────────────┐    ┌──────────────┐    ┌─────────────────────┐  │
│  │              │    │              │    │                     │  │
│  │   MITRE      │───▶│   Elastic    │───▶│  Coverage Engine   │  │
│  │   Caldera    │    │   SIEM       │    │                     │  │
│  │              │    │              │    │  • ATT&CK matrix    │  │
│  │ Adversary    │    │ Detection    │    │  • Trend tracking   │  │
│  │ Simulations  │    │ Rules (11)   │    │  • Gap analysis     │  │
│  │              │    │ Alerts Index │    │                     │  │
│  └──────────────┘    └──────────────┘    └─────────────────────┘  │
│         │                   │                      │               │
│         ▼                   ▼                      ▼               │
│    Operation           Alert                  Reports              │
│    Links →             Correlation →          • HTML               │
│    TechniqueResults    detection_fired        • JSON               │
│                                               • Navigator Layer    │
└─────────────────────────────────────────────────────────────────────┘
```

**Layer 1 — Simulation (Caldera)**: Runs adversary TTPs against lab endpoints. Each technique execution creates a "link" with a success/failure status code.

**Layer 2 — Detection (Elastic SIEM)**: 11 pre-built EQL/KQL detection rules covering the most impactful ATT&CK techniques. Fires alerts when matching events hit the index.

**Layer 3 — Coverage (PTF Engine)**: Correlates simulated techniques to fired alerts, computes per-tactic breakdown, identifies gaps, and generates reports.

---

## What You Get

| Output | Format | Description |
|--------|--------|-------------|
| HTML Report | `.html` | Self-contained dark-mode report with tactic tables, gap recommendations, trend section |
| JSON Report | `.json` | Full machine-readable report (all Pydantic models serialized) |
| Navigator Layer | `.json` | ATT&CK Navigator heatmap with color-coded technique coverage |
| History | `history.json` | Append-only run history enabling trend tracking |
| Markdown Summary | stdout | Concise summary for Slack/PR comments |

---

## Adversary Profiles

| Profile | Threat Actor | Techniques | Focus |
|---------|-------------|------------|-------|
| `apt29_cozy_bear` | APT29 | 8 | Credential harvesting, stealthy lateral movement |
| `fin7_carbanak` | FIN7 | 8 | Financially motivated, POS targeting, scheduled tasks |
| `lazarus_group` | Lazarus | 7 | Destructive attacks, crypto theft, espionage |
| `generic_ransomware` | Ransomware | 6 | Full ransomware kill chain (encrypt + inhibit recovery) |

---

## Detection Rules

| Rule File | Technique | Tactic | Query Type | Severity |
|-----------|-----------|--------|------------|----------|
| T1566_phishing | T1566.001 | Initial Access | EQL | High |
| T1078_valid_accounts | T1078 | Initial Access | KQL | Medium |
| T1059_001_powershell | T1059.001 | Execution | EQL | High |
| T1059_003_cmd | T1059.003 | Execution | EQL | High |
| T1053_scheduled_task | T1053.005 | Persistence | EQL | High |
| T1547_registry_run | T1547.001 | Persistence | EQL | High |
| T1070_log_cleared | T1070.001 | Defense Evasion | EQL | Critical |
| T1112_registry_mod | T1112 | Defense Evasion | EQL | High |
| T1003_lsass_dump | T1003.001 | Credential Access | EQL | Critical |
| T1110_brute_force | T1110.001 | Credential Access | KQL/Threshold | High |
| T1041_c2_channel | T1041 | Exfiltration | EQL | High |

---

## CLI Reference

```
ptf run         Run adversary simulation + measure coverage
ptf status      Check Caldera and Elastic connectivity
ptf rules load  Load detection rules into Elastic/Kibana
ptf rules list  Show all loaded detection rules
ptf coverage    Show coverage trend from history
ptf navigator   Export ATT&CK Navigator layer from history
ptf profiles    List available adversary profiles
```

### Key `ptf run` options

```bash
ptf run --profile apt29_cozy_bear   # run single profile
ptf run --profile all               # run all 4 profiles
ptf run --dry-run                   # show plan, don't execute
ptf run --alert-wait 120            # wait 2 minutes for alerts
ptf run --no-load-rules             # skip rule loading (assume loaded)
ptf run --verbose                   # show each technique result live
```

---

## Extending the Framework

- **Add an adversary profile** → [docs/adding-adversary-profile.md](docs/adding-adversary-profile.md)
- **Add a detection rule** → [docs/adding-detection-rule.md](docs/adding-detection-rule.md)
- **Full setup guide** → [docs/setup.md](docs/setup.md)

---

## Lab Requirements

| Component | RAM | Notes |
|-----------|-----|-------|
| Elasticsearch | ~2 GB | Requires `vm.max_map_count=262144` on Linux |
| Kibana | ~1 GB | |
| Caldera | ~512 MB | More on first boot (downloads stockpile) |
| **Total** | **~8 GB** | 8 GB Docker memory allocation recommended |

**Linux users** — run once before starting Docker:
```bash
sudo sysctl -w vm.max_map_count=262144
```
