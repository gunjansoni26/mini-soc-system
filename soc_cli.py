import argparse
from scanner import scan_network, DEFAULT_PORTS
from risk_engine import enrich_with_risk
from utils import save_json, save_csv, print_summary


def parse_ports(port_text):
    if not port_text:
        return DEFAULT_PORTS

    if "-" in port_text:
        start, end = port_text.split("-")
        return list(range(int(start), int(end) + 1))

    return [int(p.strip()) for p in port_text.split(",") if p.strip()]


def main():
    parser = argparse.ArgumentParser(description="Smart Network Scanner")
    parser.add_argument("--target", required=True, help="Target subnet, e.g. 192.168.1.0/24")
    parser.add_argument("--ports", help="Port range like 1-1000 or list like 22,80,443")
    parser.add_argument("--threads", type=int, default=100, help="Max worker threads")
    parser.add_argument("--output", choices=["json", "csv", "both"], default="both")
    args = parser.parse_args()

    ports = parse_ports(args.ports)

    print(f"[+] Starting scan on {args.target}")
    print(f"[+] Ports to scan: {len(ports)}")
    print(f"[+] Threads: {args.threads}")

    scan_results = scan_network(args.target, ports=ports, max_threads=args.threads)
    enriched_results = enrich_with_risk(scan_results)

    print_summary(enriched_results)

    if args.output in ["json", "both"]:
        save_json(enriched_results)
        print("[+] Saved JSON to results/scan_results.json")

    if args.output in ["csv", "both"]:
        save_csv(enriched_results)
        print("[+] Saved CSV to results/scan_results.csv")


if __name__ == "__main__":
    main()
