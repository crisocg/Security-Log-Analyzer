import re
import csv
import psutil
from datetime import datetime

LOG_FILE = "logs/sample_log.txt"
REPORT_FILE = "reports/security_report.csv"

failed_logins = 0
successful_logins = 0
account_lockouts = 0
suspicious_ips = []
network_connections = []
threat_findings = []

with open(LOG_FILE, "r") as file:
    logs = file.readlines()

for line in logs:
    if "Failed login attempt" in line:
        failed_logins += 1

        ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
        if ip_match:
            suspicious_ips.append(ip_match.group())

    elif "logged in successfully" in line:
        successful_logins += 1

    elif "Account locked" in line:
        account_lockouts += 1

risk_score = 0

if failed_logins >= 3:
    threat_findings.append("Multiple failed login attempts detected")
    risk_score += 15

if account_lockouts >= 1:
    threat_findings.append("Account lockout detected")
    risk_score += 10

for ip in set(suspicious_ips):
    if suspicious_ips.count(ip) >= 2:
        threat_findings.append(f"Repeated failed login activity from IP address {ip}")
        risk_score += 10

if risk_score >= 25:
    severity = "HIGH"
elif risk_score >= 10:
    severity = "MEDIUM"
else:
    severity = "LOW"

print("\n======================================")
print("      SECURITY LOG ANALYZER")
print("======================================\n")

print("Security Summary")
print("----------------")
print(f"Successful Logins : {successful_logins}")
print(f"Failed Logins     : {failed_logins}")
print(f"Account Lockouts  : {account_lockouts}")

print("\nThreat Assessment")
print("-----------------")
print(f"Risk Score : {risk_score}")
print(f"Severity   : {severity}")

print("\nThreat Findings")
print("---------------")

if threat_findings:
    for finding in threat_findings:
        print(f"- {finding}")
else:
    print("No threat findings detected.")

print("\nSuspicious IP Addresses")
print("-----------------------")

for ip in sorted(set(suspicious_ips)):
    print(ip)

print("\nActive Network Connections")
print("--------------------------")

try:
    connections = psutil.net_connections(kind="inet")
    count = 0

    for conn in connections:
        if conn.raddr:
            local_address = f"{conn.laddr.ip}:{conn.laddr.port}"
            remote_address = f"{conn.raddr.ip}:{conn.raddr.port}"
            status = conn.status

            print(
                f"Local: {local_address} "
                f"-> Remote: {remote_address} "
                f"Status: {status}"
            )

            network_connections.append([local_address, remote_address, status])
            count += 1

        if count >= 10:
            break

    if count == 0:
        print("No active remote connections detected.")

except psutil.AccessDenied:
    print("Access denied while reading active network connections.")
    print("Run the script with elevated permissions to view more connection details.")

with open(REPORT_FILE, "w", newline="") as csvfile:
    writer = csv.writer(csvfile)

    writer.writerow(["Report Generated", datetime.now()])
    writer.writerow([])
    writer.writerow(["Security Summary"])
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Successful Logins", successful_logins])
    writer.writerow(["Failed Logins", failed_logins])
    writer.writerow(["Account Lockouts", account_lockouts])
    writer.writerow(["Risk Score", risk_score])
    writer.writerow(["Severity", severity])
    writer.writerow([])
    writer.writerow(["Threat Findings"])
    for finding in threat_findings:
        writer.writerow([finding])

    writer.writerow([])
    writer.writerow(["Suspicious IP Addresses"])
    for ip in sorted(set(suspicious_ips)):
        writer.writerow([ip])

    writer.writerow([])
    writer.writerow(["Active Network Connections"])
    writer.writerow(["Local Address", "Remote Address", "Status"])
    for connection in network_connections:
        writer.writerow(connection)

print(f"\nCSV report saved to: {REPORT_FILE}")
print("\nAnalysis Complete.\n")