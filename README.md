# SOC Log Analyzer

A beginner-friendly Security Operations Center (SOC) project that analyzes authentication logs and detects suspicious activity.

## What it detects
- Failed login attempts
- Brute-force attacks (many failed logins from one IP)
- Suspicious IP addresses with repeated failures
- Successful logins after multiple failures

## How to run
python3 soc_analyzer.py sample_auth.log

## Sample output
[ALERT] Possible brute-force attack from 185.220.101.4 — 12 failed logins
[ALERT] Successful login after failures for user admin from 185.220.101.4

## Skills practiced
- Log analysis
- Threat detection logic
- Python scripting for SOC tasks
- Incident triage basics

## Roadmap
- [ ] Parse Windows Event Logs
- [ ] Detect port scanning
- [ ] Export alerts to CSV
- [ ] Email alert notifications

---
Built by Usama Munir — aspiring SOC Analyst.
