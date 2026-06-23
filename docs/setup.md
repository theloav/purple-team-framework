# Setup Guide

## Prerequisites

| Requirement | Minimum Version | Purpose |
|-------------|----------------|---------|
| Python | 3.11 | PTF framework runtime |
| Docker | 24.x | Running Caldera + Elastic stack |
| Docker Compose | 2.x | Service orchestration |
| Git | 2.x | Cloning the repository |
| RAM | 8 GB | Elasticsearch requires ~2 GB |

---

## 1. Clone and Install

```bash
git clone https://github.com/theloav/purple-team-framework.git
cd purple-team-framework

# Install PTF in editable mode with dev dependencies
pip install -e ".[dev]"

# Verify the CLI is available
ptf --help
```

---

## 2. Configure Environment

```bash
cp .env.example .env
```

Edit `.env` if your services run on non-default ports or require different credentials:

```bash
# Caldera
PTF_CALDERA_URL=http://localhost:8888
PTF_CALDERA_API_KEY=ADMIN123

# Elastic
PTF_ELASTIC_URL=http://localhost:9200
PTF_ELASTIC_KIBANA_URL=http://localhost:5601
PTF_ELASTIC_USERNAME=elastic
PTF_ELASTIC_PASSWORD=changeme
```

---

## 3. Start the Lab Stack

```bash
docker compose -f docker/docker-compose.yml up -d
```

This starts:
- **Elasticsearch 8.12** on port 9200 (security disabled for dev)
- **Kibana 8.12** on port 5601
- **MITRE Caldera** on port 8888

Caldera takes ~90 seconds to initialize on first boot as it builds plugin data.

---

## 4. Wait for Services to Come Online

```bash
# Poll until all services show green (retry every 30 seconds)
until ptf status | grep -q "OFFLINE" | wc -l | grep -q "^0$"; do
    ptf status
    sleep 30
done

# Or just run and check manually
ptf status
```

Expected output when ready:
```
┌─────────────────┬────────────────────────┬────────────┬──────────────────────┐
│ Service         │ URL                    │ Status     │ Details              │
├─────────────────┼────────────────────────┼────────────┼──────────────────────┤
│ Caldera         │ http://localhost:8888  │ ● ONLINE   │ 0 agent(s)           │
│ Elasticsearch   │ http://localhost:9200  │ ● ONLINE   │ 0 rules loaded       │
│ Kibana          │ http://localhost:5601  │ ● ONLINE   │ 0 rules loaded       │
└─────────────────┴────────────────────────┴────────────┴──────────────────────┘
```

---

## 5. Load Detection Rules

Load all 11 pre-built detection rules into Kibana:

```bash
ptf rules load
```

Verify they loaded:

```bash
ptf rules list
```

---

## 6. Deploy a Caldera Agent (Optional — for live simulation)

For live simulation against a real Windows target, deploy a Caldera agent:

**On a Windows target machine:**
```powershell
# Download and execute the Caldera agent (sandcat)
$url = "http://<your-lab-ip>:8888/file/download"
$wc = New-Object System.Net.WebClient
$wc.Headers.add("platform","windows")
$wc.Headers.add("file","sandcat.go-windows")
$data = $wc.DownloadData($url)
[System.IO.File]::WriteAllBytes("C:\Users\Public\sandcat.exe", $data)
Start-Process -FilePath "C:\Users\Public\sandcat.exe" -ArgumentList "-server http://<your-lab-ip>:8888 -group red"
```

Without a live agent, PTF will still simulate operations (with no actual execution) and you can validate detection rules using synthetic alert injection.

---

## 7. Run Your First Simulation

```bash
# Preview what will run (no execution)
ptf run --profile apt29_cozy_bear --dry-run

# Run the full simulation
ptf run --profile apt29_cozy_bear
```

PTF will:
1. Upload the APT29 adversary profile to Caldera
2. Create and run an operation
3. Wait 60 seconds for detections to process
4. Correlate Elastic alerts back to techniques
5. Generate reports in `./reports/`

---

## 8. View Reports

```bash
# Open the HTML report
open reports/apt29_*.html        # macOS
xdg-open reports/apt29_*.html   # Linux

# Import the Navigator layer
# 1. Go to https://mitre-attack.github.io/attack-navigator/
# 2. Click "Open Existing Layer"
# 3. Upload reports/apt29_*_navigator.json
```

---

## Troubleshooting

### Caldera agent not connecting
- Check that port 8888 is accessible from the target machine
- Verify the Caldera container is healthy: `docker ps` and check STATUS
- Try the Caldera web UI at http://localhost:8888 (admin/admin)

### Elastic alerts not firing
- Confirm rules are enabled: `ptf rules list`
- Check that Kibana Security is initialized: navigate to http://localhost:5601/app/security
- Increase `--alert-wait` to 120+ seconds: `ptf run --alert-wait 120 --profile apt29_cozy_bear`
- Verify the alerts index exists: `curl http://localhost:9200/.alerts-security.alerts-default/_count`

### Docker memory issues
- Elasticsearch requires at least 2 GB RAM allocated to Docker
- On macOS/Windows: Docker Desktop → Settings → Resources → set Memory to 6+ GB
- On Linux: `sysctl -w vm.max_map_count=262144`

### Port conflicts
- If 9200 or 5601 are in use: modify `docker/docker-compose.yml` port mappings
- Update `.env` to match the new ports

### Operation finishes with all techniques "not_run"
- No Caldera agent is connected — deploy an agent on a target machine
- Or use `--dry-run` to see the simulation plan without execution
