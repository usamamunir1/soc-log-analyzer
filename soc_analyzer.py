#!/usr/bin/env python3
"""
SOC Log Analyzer

Reads an SSH authentication log and detects suspicious activity:
- Failed login attempts
- Possible brute-force attacks (5 or more failed logins from one IP)
- Successful logins from IPs that previously had failed logins

Usage:
    python3 soc_analyzer.py sample_auth.log
"""

import re
import sys
from collections import Counter

# An IP address has been seen this many times failing to log in
# before we treat it as a possible brute-force attack.
BRUTE_FORCE_THRESHOLD = 5

# Regex patterns for sshd-style log lines, e.g.:
#   Failed password for invalid user admin from 185.220.101.4 port 51234 ssh2
#   Failed password for root from 185.220.101.4 port 51235 ssh2
#   Accepted password for usama from 203.0.113.25 port 51240 ssh2
IP_PATTERN = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from " + IP_PATTERN
)
ACCEPTED_PATTERN = re.compile(
    r"Accepted password for (?P<user>\S+) from " + IP_PATTERN
)


def analyze_log(path):
    """Analyze the log file at *path* and print alerts plus a summary."""
    total_lines = 0
    failed_logins = 0
    successful_logins = 0
    failed_by_ip = Counter()
    success_after_failure_alerts = []

    with open(path, "r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            total_lines += 1

            failed_match = FAILED_PATTERN.search(line)
            if failed_match:
                # Count every failed login against its source IP.
                failed_logins += 1
                failed_by_ip[failed_match.group("ip")] += 1
                continue

            accepted_match = ACCEPTED_PATTERN.search(line)
            if accepted_match:
                successful_logins += 1
                ip = accepted_match.group("ip")
                user = accepted_match.group("user")
                # A success from an IP that already failed is suspicious:
                # the attacker may finally have guessed the password.
                if failed_by_ip[ip] > 0:
                    success_after_failure_alerts.append(
                        "[ALERT] Successful login after failures "
                        f"for user {user} from {ip}"
                    )

    # Alert on IPs whose failed-login count reaches the threshold.
    for ip, count in failed_by_ip.most_common():
        if count >= BRUTE_FORCE_THRESHOLD:
            print(
                f"[ALERT] Possible brute-force attack from {ip} "
                f", {count} failed logins"
            )

    for alert in success_after_failure_alerts:
        print(alert)

    # Summary for quick incident triage.
    print()
    print("Summary")
    print("-------")
    print(f"Total lines analyzed: {total_lines}")
    print(f"Failed logins: {failed_logins}")
    print(f"Successful logins: {successful_logins}")
    print("Top suspicious IPs (by failed logins):")
    if failed_by_ip:
        for ip, count in failed_by_ip.most_common(5):
            print(f"  {ip}: {count} failed login(s)")
    else:
        print("  None")


def main():
    # Expect exactly one argument: the path to the log file.
    if len(sys.argv) != 2:
        print("Usage: python3 soc_analyzer.py <log_file>")
        sys.exit(1)

    try:
        analyze_log(sys.argv[1])
    except FileNotFoundError:
        print(f"Error: log file not found: {sys.argv[1]}")
        sys.exit(1)


if __name__ == "__main__":
    main()
