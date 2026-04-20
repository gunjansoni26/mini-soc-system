SUSPICIOUS_PORT_RULES = {
    21: (10, "FTP exposed"),
    23: (20, "Telnet exposed"),
    69: (15, "TFTP exposed"),
    111: (10, "RPC exposed"),
    135: (10, "MSRPC exposed"),
    137: (10, "NetBIOS exposed"),
    138: (10, "NetBIOS exposed"),
    139: (15, "NetBIOS session service exposed"),
    445: (25, "SMB exposed"),
    1433: (15, "MSSQL exposed"),
    1521: (15, "Oracle DB exposed"),
    3306: (15, "MySQL exposed"),
    3389: (20, "RDP exposed"),
    5432: (15, "PostgreSQL exposed"),
    5900: (20, "VNC exposed"),
    6379: (20, "Redis exposed"),
}


def calculate_risk(host):
    score = 0
    flags = []

    open_ports = host.get("open_ports", [])
    port_numbers = [entry["port"] for entry in open_ports]

    for port in port_numbers:
        if port in SUSPICIOUS_PORT_RULES:
            points, reason = SUSPICIOUS_PORT_RULES[port]
            score += points
            flags.append(reason)

    if len(port_numbers) >= 5:
        score += 15
        flags.append("Multiple open ports")

    if len(port_numbers) >= 10:
        score += 20
        flags.append("Large attack surface")

    if host.get("hostname") == "Unknown":
        score += 5
        flags.append("Hostname unresolved")

    unknown_services = [entry for entry in open_ports if entry.get("service") == "Unknown"]
    if unknown_services:
        score += 10
        flags.append("Unknown service detected")

    score = min(score, 100)

    if score <= 20:
        level = "Low"
    elif score <= 50:
        level = "Medium"
    elif score <= 80:
        level = "High"
    else:
        level = "Critical"

    host["risk_score"] = score
    host["risk_level"] = level
    host["flags"] = sorted(list(set(flags)))
    return host


def enrich_with_risk(scan_results):
    return [calculate_risk(host) for host in scan_results]

