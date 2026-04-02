# TheHive Alerts Mockup

This repository contains synthetic security alerts for testing and research purposes with TheHive.

## Dataset Structure

```
thehive_alerts_mockup/
├── campaing-a/              # Finance Ransomware Campaign (15 alerts)
│   └── finance-ransomware-alerts.json
├── campaing-b/              # HR Insider Threat Campaign (15 alerts)
│   └── hr-insider-threat-alerts.json
├── noise/                   # Background Noise Alerts (70 alerts)
│   └── noise-alerts.json
├── push_alerts_to_thehive.py
├── delete_all_alerts.py
├── requirements.txt
└── README.md
```

## Alert Campaigns

### Campaign A: Finance Ransomware (15 alerts)
- **Join Keys**: IP `45.10.20.99`, User `b.smith`, Hash `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Phases**:
  - Phase 1: Phishing (4 alerts)
  - Phase 2: Execution (6 alerts)
  - Phase 3: Impact - Ransomware (5 alerts)

### Campaign B: HR Insider Threat (15 alerts)
- **Join Keys**: User `h.potter`, IP `8.8.8.8`, Path `/HR/Salaries/2024`
- **Phases**:
  - Phase 1: Access - Impossible Travel (4 alerts)
  - Phase 2: Collection - Data Access (5 alerts)
  - Phase 3: Exfiltration (6 alerts)

### Noise Alerts (70 alerts)
Random security events including:
- Failed login attempts
- Software updates
- Port scans
- System resource alerts (CPU, Memory, Disk)

## Installation

### 1. Install Python Dependencies

```bash
pip install -r requirements.txt
```

Or install directly:
```bash
pip install thehive4py
```

### 2. Create Organisation and Org-Admin (required for alert creation)

The admin user doesn't have `manageAlert/create` permission. Create the demo org first:

```bash
cd ~/dev/Pessoal/thehive_deploy/docker/testing
bash ./scripts/init_thehive_org.sh
```

This creates org `demo` and user `thehive@thehive.local` / `thehive1234` (org-admin with alert permissions).

### 3. Configure Connection (optional)

Defaults work with Docker TheHive setup:
- **URL:** https://localhost/thehive
- **User:** thehive@thehive.local
- **Password:** thehive1234
- **Organisation:** demo

Override via env vars: `THEHIVE_URL`, `THEHIVE_USERNAME`, `THEHIVE_PASSWORD`, `THEHIVE_ORGANISATION`, `THEHIVE_API_KEY`

## Usage

### Push All Alerts

```bash
python push_alerts_to_thehive.py
```

### Delete All Alerts

```bash
python delete_all_alerts.py
```

Uses the same env vars as push. Deletes all alerts from the configured organisation.

### Compare Agent Results vs Ground Truth

After running the LangGraph agent to triage alerts, compare TheHive state with expected outcomes:

```bash
# From thehive_mockup_alerts (loads ../thehive-langgraph-agent/.env if dotenv installed)
python compare_agent_results.py
```

With env from agent project:
```bash
pip install python-dotenv  # if not installed
cd thehive_mockup_alerts && python compare_agent_results.py
```
The script auto-loads `../thehive-langgraph-agent/.env` when dotenv is available.

**Ground truth:**
- Campaign A & B: alerts should be promoted/merged to case (status Imported or has case link)
- Noise: alerts should be closed as FalsePositive or Ignored

This will:
- Connect to your TheHive instance
- Process all JSON files in `campaing-a/`, `campaing-b/`, and `noise/` folders
- Push each alert to TheHive
- Display progress and summary statistics

### Expected Output

```
======================================================================
Starting alert push to TheHive
======================================================================

📁 Processing folder: campaing-a
----------------------------------------------------------------------
Read 15 alerts from finance-ransomware-alerts.json

Processing 15 alerts from finance-ransomware-alerts.json...
✓ Successfully pushed alert: Suspicious Email (sourceRef: a1f2e8d4-9c3b-4a1e-8f7d-1a2b3c4d5e6f)
✓ Successfully pushed alert: Suspicious Email (sourceRef: b2e3f9d5-1d4c-5b2f-9e8d-2b3c4d5e6f7a)
...
Completed finance-ransomware-alerts.json: 15 succeeded, 0 failed

======================================================================
SUMMARY
======================================================================
Files processed: 3
✓ Alerts pushed successfully: 100
✗ Alerts failed: 0
Total alerts: 100
======================================================================
```

## Script Features

- ✅ **Modern thehive4py API** - Uses the latest API instead of legacy methods
- ✅ **Type hints** for better code clarity
- ✅ **Detailed logging** with timestamps and progress tracking
- ✅ **Error handling** with rich context for debugging
- ✅ **Batch processing** of multiple alert files
- ✅ **Statistics** tracking (success/failed counts)
- ✅ **Observable conversion** to TheHive artifacts
- ✅ **Configuration validation** before execution

## Alert Schema

Each alert follows TheHive 5 JSON schema:

```json
{
  "type": "Alert Category",
  "source": "Agent_Simulation",
  "sourceRef": "unique-uuid",
  "title": "Alert Title",
  "description": "Alert description",
  "severity": 1-4,
  "date": 1732708800000,
  "tags": ["tag1", "tag2"],
  "tlp": 2,
  "pap": 2,
  "flag": false,
  "status": "New",
  "observables": [
    {
      "dataType": "ip|domain|hash|url|username|filename",
      "data": ["value"],
      "message": "Context",
      "tlp": 2,
      "ioc": true,
      "sighted": false
    }
  ]
}
```

## Troubleshooting

### Connection Errors

```
Failed to connect to TheHive: [Errno 111] Connection refused
```
**Solution**: Ensure TheHive is running on the specified URL.

### Authentication Errors

```
Status: 401, Response: Unauthorized
```
**Solution**: Check that your API key is valid and has the correct permissions.

### Module Not Found

```
ModuleNotFoundError: No module named 'thehive4py'
```
**Solution**: Install dependencies with `pip install -r requirements.txt`

## Research Notes

- All alerts have unique `sourceRef` UUIDs
- Campaign alerts share common IOCs (IPs, users, hashes) for correlation analysis
- Noise alerts use distinct entities to avoid false correlations
- Timestamps progress chronologically within each campaign

## License

This dataset is for research and testing purposes only.

