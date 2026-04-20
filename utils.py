import csv
import json
import os
from datetime import datetime


def ensure_results_dir():
    os.makedirs("results", exist_ok=True)


def save_json(data, filename="results/scan_results.json"):
    ensure_results_dir()
    payload = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hosts": data,
    }
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=4)


def save_csv(data, filename="results/scan_results.csv"):
    ensure_results_dir()
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "IP", "MAC", "Hostname", "Open Ports", "Services",
            "Risk Score", "Risk Level", "Flags"
        ])

        for host in data:
            open_ports = ", ".join(str(p["port"]) for p in host.get("open_ports", []))
            services = ", ".join(p["service"] for p in host.get("open_ports", []))
            flags = ", ".join(host.get("flags", []))

            writer.writerow([
                host.get("ip"),
                host.get("mac"),
                host.get("hostname"),
                open_ports,
                services,
                host.get("risk_score"),
                host.get("risk_level"),
                flags,
            ])


def load_json(filename="results/scan_results.json"):
    if not os.path.exists(filename):
        return {"generated_at": None, "hosts": []}

    with open(filename, "r", encoding="utf-8") as f:
        return json.load(f)


def print_summary(data):
    print("\n========== SMART NETWORK SCANNER RESULTS ==========")

    for host in data:
        print(f"\nIP Address   : {host['ip']}")
        print(f"MAC Address  : {host['mac']}")
        print(f"Hostname     : {host['hostname']}")
        print(f"Risk Score   : {host['risk_score']}")
        print(f"Risk Level   : {host['risk_level']}")
        print(f"Flags        : {', '.join(host['flags']) if host['flags'] else 'None'}")

        if host["open_ports"]:
            print("Open Ports   :")
            for port_info in host["open_ports"]:
                print(f"  - {port_info['port']} ({port_info['service']})")
        else:
            print("Open Ports   : None")

    print("\n===================================================")
