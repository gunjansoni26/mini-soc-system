import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from scapy.all import ARP, Ether, srp

COMMON_SERVICES = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    111: "RPC",
    123: "NTP",
    135: "MSRPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    1723: "PPTP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 69, 80, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 389, 443, 445, 587, 993, 995, 1433, 1521, 1723, 3306,
    3389, 5432, 5900, 6379, 8080, 8443
]


def discover_hosts(target_subnet, timeout=2):
    arp = ARP(pdst=target_subnet)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, timeout=timeout, verbose=0)[0]

    hosts = []
    for _, received in result:
        hosts.append({
            "ip": received.psrc,
            "mac": received.hwsrc
        })
    return hosts


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "Unknown"


def scan_single_port(ip, port, timeout=1):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        result = sock.connect_ex((ip, port))
        if result == 0:
            service = COMMON_SERVICES.get(port, "Unknown")
            return {
                "port": port,
                "service": service,
                "state": "open"
            }
    except Exception:
        return None
    finally:
        sock.close()

    return None


def scan_ports(ip, ports=None, max_threads=100):
    ports = ports or DEFAULT_PORTS
    open_ports = []

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = [executor.submit(scan_single_port, ip, port) for port in ports]
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    return open_ports


def scan_network(target_subnet, ports=None, max_threads=100):
    hosts = discover_hosts(target_subnet)
    scan_results = []

    for host in hosts:
        ip = host["ip"]
        mac = host["mac"]
        hostname = resolve_hostname(ip)
        open_ports = scan_ports(ip, ports=ports, max_threads=max_threads)

        scan_results.append({
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "open_ports": open_ports
        })

    return scan_results


def continuous_scan(target_subnet, ports=None, max_threads=100, interval=10):
    print("[+] Mini SOC Step 1 Started")
    print(f"[+] Monitoring subnet: {target_subnet}")
    print(f"[+] Scan interval: {interval} seconds")

    while True:
        print("\n" + "=" * 60)
        print("[+] Running continuous network scan...")

        from risk_engine import enrich_with_risk
	from utils import save_json, save_csv

	enriched_results = enrich_with_risk(results)
	save_json(enriched_results)
	save_csv(enriched_results)

        if results:
            for host in results:
                print(f"\nIP Address  : {host['ip']}")
                print(f"MAC Address : {host['mac']}")
                print(f"Hostname    : {host['hostname']}")

                if host["open_ports"]:
                    print("Open Ports  :")
                    for port in host["open_ports"]:
                        print(f"  - {port['port']} ({port['service']})")
                else:
                    print("Open Ports  : None")
        else:
            print("[-] No live hosts found.")

        print(f"\n[+] Waiting {interval} seconds for next scan...")
        time.sleep(interval)


if __name__ == "__main__":
    continuous_scan("10.0.2.0/24", ports=DEFAULT_PORTS, max_threads=100, interval=10)
