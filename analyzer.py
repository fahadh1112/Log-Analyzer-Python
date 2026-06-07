failed_count = 0
auth_failures = 0
suspicious_lines = []

with open("logs.txt", "r", errors="ignore") as file:
    logs = file.readlines()

for line in logs:

    line_lower = line.lower()

    if "failed" in line_lower:
        failed_count += 1
        suspicious_lines.append(line.strip())

    if "authentication failure" in line_lower:
        auth_failures += 1

report = f"""
================================
LOG ANALYZER REPORT
================================

Failed Events Found: {failed_count}

Authentication Failures: {auth_failures}

Suspicious Events Captured: {len(suspicious_lines)}
"""

print(report)

with open("report.txt", "w") as output:
    output.write(report)

    output.write("\n\n===== Suspicious Events =====\n")

    for event in suspicious_lines[:20]:
        output.write(event + "\n")

print("Report saved to report.txt")
