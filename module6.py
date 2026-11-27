
import json
import os
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

# ==========================================
# DEFENSIVE SECURITY & INCIDENT RESPONSE LAB
# ==========================================

BASE_DIR = Path(__file__).parent
LOG_DIR = BASE_DIR / "Logs"
REPORT_DIR = BASE_DIR / "Reports"

LOG_FILE = LOG_DIR / "security_logs.json"
REPORT_FILE = REPORT_DIR / "Incident_Investigation_Report.txt"

# Educational IoC threat intelligence list.
# These are example addresses for simulation only.
KNOWN_MALICIOUS_IPS = {
    "203.0.113.10",
    "198.51.100.25"
}

alerts = []

# ==========================================
# 1. GENERATE SAMPLE SECURITY LOGS
# ==========================================

def generate_logs():

    LOG_DIR.mkdir(exist_ok=True)

    sample_logs = [
        {
            "timestamp": "2026-11-27 09:00:00",
            "event_type": "login_success",
            "source_ip": "192.168.1.10",
            "username": "student",
            "details": "Successful login"
        },
        {
            "timestamp": "2026-11-27 09:01:00",
            "event_type": "login_failed",
            "source_ip": "192.168.1.50",
            "username": "admin",
            "details": "Incorrect password"
        },
        {
            "timestamp": "2026-11-27 09:01:10",
            "event_type": "login_failed",
            "source_ip": "192.168.1.50",
            "username": "admin",
            "details": "Incorrect password"
        },
        {
            "timestamp": "2026-11-27 09:01:20",
            "event_type": "login_failed",
            "source_ip": "192.168.1.50",
            "username": "admin",
            "details": "Incorrect password"
        },
        {
            "timestamp": "2026-11-27 09:03:00",
            "event_type": "malware_detected",
            "source_ip": "192.168.1.20",
            "username": "user1",
            "details": "Suspicious executable detected"
        },
        {
            "timestamp": "2026-11-27 09:04:00",
            "event_type": "firewall_block",
            "source_ip": "203.0.113.10",
            "username": "unknown",
            "details": "Firewall blocked connection"
        },
        {
            "timestamp": "2026-11-27 09:05:00",
            "event_type": "privilege_escalation",
            "source_ip": "192.168.1.30",
            "username": "user2",
            "details": "Unexpected administrator privilege"
        },
        {
            "timestamp": "2026-11-27 09:06:00",
            "event_type": "unauthorized_access",
            "source_ip": "198.51.100.25",
            "username": "unknown",
            "details": "Unauthorized resource access attempt"
        },
        {
            "timestamp": "2026-11-27 09:07:00",
            "event_type": "login_success",
            "source_ip": "192.168.1.10",
            "username": "student",
            "details": "Successful login"
        }
    ]

    with open(LOG_FILE, "w", encoding="utf-8") as file:
        json.dump(sample_logs, file, indent=4)

    print("\nSample security logs generated successfully!")
    print("Location:", LOG_FILE)

# ==========================================
# 2. LOAD SECURITY LOGS
# ==========================================

def load_logs():

    if not LOG_FILE.exists():
        print("\nNo log file found.")
        print("Generate sample logs first.")
        return []

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            logs = json.load(file)

        if not isinstance(logs, list):
            print("Invalid log file format.")
            return []

        required_fields = {
            "timestamp",
            "event_type",
            "source_ip",
            "username",
            "details"
        }

        for event in logs:
            if not isinstance(event, dict):
                print("Invalid event found.")
                return []

            if not required_fields.issubset(event):
                print("A log entry is missing required fields.")
                return []

        return logs

    except (json.JSONDecodeError, OSError):
        print("Unable to read security logs.")
        return []

# ==========================================
# 3. SIEM LOG MONITORING
# ==========================================

def monitor_logs(logs):

    print("\n========== SIEM LOG MONITORING ==========")

    event_counts = Counter(
        event["event_type"] for event in logs
    )

    print("Total Events:", len(logs))

    for event, count in event_counts.items():
        print(f"{event}: {count}")

    print("\nLog monitoring completed.")

# ==========================================
# 4. THREAT DETECTION
# ==========================================

def detect_threats(logs):

    global alerts
    alerts = []

    print("\n========== THREAT DETECTION ==========")

    failed_logins = defaultdict(list)

    for event in logs:

        event_type = event["event_type"]
        source_ip = event["source_ip"]

        # Detect repeated failed login attempts
        if event_type == "login_failed":
            failed_logins[source_ip].append(event)

        # Detect known IoC addresses
        if source_ip in KNOWN_MALICIOUS_IPS:

            alerts.append({
                "severity": "HIGH",
                "category": "Known IoC Address",
                "source_ip": source_ip,
                "description": "Source IP matches the educational IoC list."
            })

        # Endpoint malware detection
        if event_type == "malware_detected":

            alerts.append({
                "severity": "CRITICAL",
                "category": "Endpoint Malware",
                "source_ip": source_ip,
                "description": event["details"]
            })

        # Privilege escalation
        if event_type == "privilege_escalation":

            alerts.append({
                "severity": "HIGH",
                "category": "Privilege Escalation",
                "source_ip": source_ip,
                "description": event["details"]
            })

        # Unauthorized access
        if event_type == "unauthorized_access":

            alerts.append({
                "severity": "HIGH",
                "category": "Unauthorized Access",
                "source_ip": source_ip,
                "description": event["details"]
            })

        # Firewall monitoring
        if event_type == "firewall_block":

            alerts.append({
                "severity": "MEDIUM",
                "category": "Firewall Block Event",
                "source_ip": source_ip,
                "description": event["details"]
            })

    # Brute-force detection
    for source_ip, events in failed_logins.items():

        if len(events) >= 3:

            alerts.append({
                "severity": "HIGH",
                "category": "Possible Brute Force",
                "source_ip": source_ip,
                "description": (
                    f"{len(events)} failed login attempts detected."
                )
            })

    print("Total Alerts Detected:", len(alerts))

    for index, alert in enumerate(alerts, 1):

        print(f"\nAlert {index}")
        print("Severity:", alert["severity"])
        print("Category:", alert["category"])
        print("Source IP:", alert["source_ip"])
        print("Details:", alert["description"])

# ==========================================
# 5. EVENT CORRELATION
# ==========================================

def correlate_events(logs):

    print("\n========== EVENT CORRELATION ==========")

    ip_events = defaultdict(list)

    for event in logs:

        ip_events[event["source_ip"]].append(
            event["event_type"]
        )

    for ip, events in ip_events.items():

        if len(events) > 1:

            print(f"\nSource IP: {ip}")
            print("Related Events:", ", ".join(events))

            if "login_failed" in events and "login_success" in events:
                print("Observation: Failed login followed by successful login.")

            if "unauthorized_access" in events:
                print("Observation: Unauthorized access activity detected.")

    print("\nEvent correlation completed.")

# ==========================================
# 6. INCIDENT RESPONSE RECOMMENDATIONS
# ==========================================

def response_recommendations():

    print("\n========== INCIDENT RESPONSE ==========")

    recommendations = {

        "Known IoC Address": [
            "Validate the IP against trusted threat intelligence.",
            "Investigate related network activity.",
            "Block the IP if confirmed malicious."
        ],

        "Possible Brute Force": [
            "Review authentication logs.",
            "Apply account lockout or rate limiting.",
            "Enable multi-factor authentication.",
            "Investigate successful logins from the same source."
        ],

        "Endpoint Malware": [
            "Isolate the affected endpoint.",
            "Run an approved antivirus scan.",
            "Preserve relevant evidence.",
            "Remove malware and restore from a clean backup."
        ],

        "Privilege Escalation": [
            "Review administrator privileges.",
            "Disable unauthorized accounts or access.",
            "Investigate affected system activity.",
            "Apply least privilege principles."
        ],

        "Unauthorized Access": [
            "Review access control policies.",
            "Investigate the affected resource.",
            "Revoke unauthorized sessions.",
            "Strengthen authentication."
        ],

        "Firewall Block Event": [
            "Review firewall rules.",
            "Check whether the connection is expected.",
            "Monitor repeated blocked connections."
        ]
    }

    for alert in alerts:

        category = alert["category"]

        print(f"\n{category}:")

        for recommendation in recommendations.get(
            category, ["Investigate the event."]
        ):
            print("-", recommendation)

# ==========================================
# 7. INCIDENT SEVERITY SUMMARY
# ==========================================

def risk_summary():

    print("\n========== INCIDENT RISK SUMMARY ==========")

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    for level in levels:

        print(
            f"{level}: {severity_counts.get(level, 0)}"
        )

    print("""
SEVERITY DEFINITIONS:

CRITICAL - Immediate investigation and containment.
HIGH     - Urgent security investigation.
MEDIUM   - Investigate and monitor.
LOW      - Routine security review.
""")

# ==========================================
# 8. GENERATE INVESTIGATION REPORT
# ==========================================

def generate_report(logs):

    REPORT_DIR.mkdir(exist_ok=True)

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    report = []

    report.append("SECURITY INCIDENT INVESTIGATION REPORT")
    report.append("=" * 45)

    report.append(
        "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

    report.append("\n1. INVESTIGATION SUMMARY")
    report.append(f"Total log events: {len(logs)}")
    report.append(f"Total alerts: {len(alerts)}")

    report.append("\n2. DETECTED INCIDENTS")

    if not alerts:
        report.append("No alerts detected.")

    for index, alert in enumerate(alerts, 1):

        report.append(f"\nIncident {index}")
        report.append("Severity: " + alert["severity"])
        report.append("Category: " + alert["category"])
        report.append("Source IP: " + alert["source_ip"])
        report.append("Details: " + alert["description"])

    report.append("\n3. RISK CLASSIFICATION")

    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        report.append(
            f"{level}: {severity_counts.get(level, 0)}"
        )

    report.append("\n4. INCIDENT RESPONSE LIFECYCLE")

    report.append("""
1. Preparation:
   Maintain monitoring and incident response procedures.

2. Detection:
   Identify suspicious events from security logs.

3. Analysis:
   Investigate alerts and correlate related events.

4. Containment:
   Isolate affected systems and restrict malicious access.

5. Eradication:
   Remove malicious files and unauthorized access.

6. Recovery:
   Restore affected systems safely.

7. Lessons Learned:
   Document findings and improve security controls.
""")

    report.append("\n5. RECOMMENDED RESPONSE STEPS")

    for alert in alerts:

        report.append("\n" + alert["category"])

        response_map = {
            "Known IoC Address":
                "Validate threat intelligence and investigate connections.",

            "Possible Brute Force":
                "Review login history and strengthen authentication.",

            "Endpoint Malware":
                "Isolate the endpoint and investigate malware.",

            "Privilege Escalation":
                "Review user permissions and revoke unauthorized privileges.",

            "Unauthorized Access":
                "Investigate access logs and strengthen access controls.",

            "Firewall Block Event":
                "Review firewall activity and monitor repeated attempts."
        }

        report.append(
            response_map.get(alert["category"], "Investigate the alert.")
        )

    report.append("\n6. CONCLUSION")

    report.append("""
The Defensive Security and Incident Response Lab
demonstrates log monitoring, threat detection,
event correlation and incident investigation.

The identified alerts require validation before
being treated as confirmed security incidents.

All results in the default dataset are simulated.
""")

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        file.write("\n".join(report))

    print("\nInvestigation report generated!")
    print("Location:", REPORT_FILE)

# ==========================================
# 9. INCIDENT RESPONSE LIFECYCLE
# ==========================================

def show_lifecycle():

    print("""
========== INCIDENT RESPONSE LIFECYCLE ==========

1. PREPARATION
   Prepare security tools and response procedures.

2. DETECTION
   Monitor logs and identify suspicious activities.

3. ANALYSIS
   Investigate alerts and correlate events.

4. CONTAINMENT
   Limit the spread of an incident.

5. ERADICATION
   Remove the threat.

6. RECOVERY
   Restore affected systems.

7. LESSONS LEARNED
   Document the incident and improve security.
""")

# ==========================================
# MAIN MENU
# ==========================================

def main():

    print("\n==========================================")
    print(" DEFENSIVE SECURITY & INCIDENT RESPONSE")
    print("==========================================")

    while True:

        print("""
1. Generate Sample Security Logs
2. SIEM Log Monitoring
3. Threat Detection
4. Event Correlation
5. Incident Response Recommendations
6. Incident Risk Summary
7. Generate Investigation Report
8. Incident Response Lifecycle
9. Exit
""")

        choice = input("Enter your choice: ")

        if choice == "1":
            generate_logs()

        elif choice == "2":
            logs = load_logs()
            if logs:
                monitor_logs(logs)

        elif choice == "3":
            logs = load_logs()
            if logs:
                detect_threats(logs)

        elif choice == "4":
            logs = load_logs()
            if logs:
                correlate_events(logs)

        elif choice == "5":
            if not alerts:
                print("Run Threat Detection first.")
            else:
                response_recommendations()

        elif choice == "6":
            if not alerts:
                print("Run Threat Detection first.")
            else:
                risk_summary()

        elif choice == "7":
            logs = load_logs()
            if logs:
                detect_threats(logs)
                generate_report(logs)

        elif choice == "8":
            show_lifecycle()

        elif choice == "9":
            print("Exiting Incident Response Lab...")
            break

        else:
            print("Invalid choice. Try again.")

if __name__ == "__main__":
    main()