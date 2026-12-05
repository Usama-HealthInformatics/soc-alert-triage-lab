
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# Project directories
PROJECT_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = PROJECT_DIR / "data" / "windows_auth_events.csv"
REPORT_DIR = PROJECT_DIR / "reports"
REPORT_FILE = REPORT_DIR / "soc_alert_report.txt"

FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_MINUTES = 10


def load_events():
    """Load and sort simulated Windows authentication events."""
    events = []

    with LOG_FILE.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            row["event_id"] = int(row["event_id"])
            row["parsed_time"] = datetime.fromisoformat(row["timestamp"])
            events.append(row)

    return sorted(events, key=lambda event: event["parsed_time"])


def analyze_events(events):
    """Identify suspicious authentication patterns."""
    alerts = []
    failed_by_account = defaultdict(list)
    brute_force_detected = set()

    for event in events:
        username = event["username"]
        source_ip = event["source_ip"]
        event_id = event["event_id"]
        event_time = event["parsed_time"]
        account_key = (username, source_ip)

        if event_id == 4625:
            failed_by_account[account_key].append(event)

            recent_failures = [
                item for item in failed_by_account[account_key]
                if event_time - timedelta(
                    minutes=TIME_WINDOW_MINUTES
                ) <= item["parsed_time"] <= event_time
            ]

            if (
                len(recent_failures) >= FAILED_LOGIN_THRESHOLD
                and account_key not in brute_force_detected
            ):
                brute_force_detected.add(account_key)

                alerts.append({
                    "severity": "HIGH",
                    "type": "Repeated Failed Logins",
                    "username": username,
                    "source_ip": source_ip,
                    "time": event["timestamp"],
                    "details": (
                        f"{len(recent_failures)} failed login attempts "
                        f"within {TIME_WINDOW_MINUTES} minutes."
                    )
                })

        elif event_id == 4624:
            previous_failures = [
                item for item in failed_by_account[account_key]
                if event_time - timedelta(
                    minutes=TIME_WINDOW_MINUTES
                ) <= item["parsed_time"] < event_time
            ]

            if len(previous_failures) >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "severity": "CRITICAL",
                    "type": "Successful Login After Repeated Failures",
                    "username": username,
                    "source_ip": source_ip,
                    "time": event["timestamp"],
                    "details": (
                        f"Successful login after "
                        f"{len(previous_failures)} failed attempts."
                    )
                })

        elif event_id == 4672:
            alerts.append({
                "severity": "MEDIUM",
                "type": "Special Privileges Assigned",
                "username": username,
                "source_ip": source_ip,
                "time": event["timestamp"],
                "details": "Review privileged account activity."
            })

    return alerts


def generate_report(events, alerts):
    """Generate a readable SOC investigation report."""
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    severity_counts = defaultdict(int)

    for alert in alerts:
        severity_counts[alert["severity"]] += 1

    lines = [
        "SOC ALERT TRIAGE LAB - INVESTIGATION REPORT",
        "=" * 55,
        f"Total events analyzed: {len(events)}",
        f"Total alerts generated: {len(alerts)}",
        "",
        "ALERT SUMMARY",
        "-" * 55,
    ]

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        lines.append(
            f"{severity}: {severity_counts[severity]}"
        )

    lines.extend(["", "DETAILED ALERTS", "-" * 55])

    if not alerts:
        lines.append("No suspicious events detected.")

    for number, alert in enumerate(alerts, start=1):
        lines.extend([
            f"Alert #{number}",
            f"Severity: {alert['severity']}",
            f"Type: {alert['type']}",
            f"Username: {alert['username']}",
            f"Source IP: {alert['source_ip']}",
            f"Timestamp: {alert['time']}",
            f"Details: {alert['details']}",
            "-" * 55,
        ])

    lines.extend([
        "",
        "ANALYST NOTES",
        "These alerts are based on simulated lab data.",
        "Automated detection does not prove malicious activity.",
        "An analyst should validate context before escalation.",
    ])

    REPORT_FILE.write_text("\n".join(lines), encoding="utf-8")

    return severity_counts


def main():
    if not LOG_FILE.exists():
        print(f"ERROR: Log file not found: {LOG_FILE}")
        return

    events = load_events()
    alerts = analyze_events(events)
    severity_counts = generate_report(events, alerts)

    print("\nSOC ALERT TRIAGE LAB")
    print("=" * 40)
    print(f"Events analyzed: {len(events)}")
    print(f"Alerts generated: {len(alerts)}")

    print("\nAlert severity summary:")

    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        print(f"{severity}: {severity_counts[severity]}")

    print(f"\nInvestigation report saved to:\n{REPORT_FILE}")


if __name__ == "__main__":
    main()
