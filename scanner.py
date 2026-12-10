#!/usr/bin/env python3
"""
Python Network Security Scanner
A small TCP connect scanner for localhost/private IPv4 addresses.
Use only on systems and networks you own or are authorized to test.
"""
import argparse
import csv
import ipaddress
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                443, 445, 3306, 3389, 5432, 5900, 8080, 8443]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MS-RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt"
}

def validate_target(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Enter a valid IPv4 address.")
    if ip.version != 4:
        raise argparse.ArgumentTypeError("This version supports IPv4 addresses only.")
    if not (ip.is_private or ip.is_loopback):
        raise argparse.ArgumentTypeError(
            "Safety restriction: target must be localhost or a private IPv4 address."
        )
    return str(ip)

def parse_ports(value):
    ports = set()
    try:
        for part in value.split(","):
            part = part.strip()
            if not part:
                raise ValueError
            if "-" in part:
                start, end = map(int, part.split("-", 1))
                if start < 1 or end > 65535 or start > end:
                    raise ValueError
                ports.update(range(start, end + 1))
            else:
                port = int(part)
                if not 1 <= port <= 65535:
                    raise ValueError
                ports.add(port)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Invalid ports. Example: 22,80,443 or 1-100."
        )
    if len(ports) > 1000:
        raise argparse.ArgumentTypeError("Maximum 1000 ports per scan.")
    return sorted(ports)

def scan_port(target, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))
        state = "open" if result == 0 else "closed|filtered"
    except OSError:
        state = "closed|filtered"
    return {"port": port, "state": state,
            "service": SERVICE_NAMES.get(port, "unknown")}

def safe_prefix(value):
    # Keep report files in the project folder and prevent path traversal.
    cleaned = "".join(c for c in value if c.isalnum() or c in ("-", "_"))
    return cleaned[:60] or "scan_report"

def main():
    parser = argparse.ArgumentParser(
        description="TCP port scanner for localhost/private IPv4 targets."
    )
    parser.add_argument("target", type=validate_target,
                        help="Target IP, e.g. 127.0.0.1 or 192.168.1.10")
    parser.add_argument("--ports", type=parse_ports, default=COMMON_PORTS,
                        help="Ports such as 22,80,443 or range 1-100 (default: common ports)")
    parser.add_argument("--timeout", type=float, default=0.6,
                        help="Timeout in seconds (0.1 to 5; default 0.6)")
    parser.add_argument("--output", default="",
                        help="Optional report filename prefix")
    args = parser.parse_args()

    if not 0.1 <= args.timeout <= 5:
        parser.error("--timeout must be between 0.1 and 5 seconds")

    print("\nPYTHON NETWORK SECURITY SCANNER")
    print("=" * 44)
    print(f"Target IPv4 : {args.target}")
    print(f"Ports       : {len(args.ports)}")
    print("Scan type   : TCP connect")
    print("Scope       : localhost/private IPv4 only")
    print("\nScanning ports...")

    results = []
    with ThreadPoolExecutor(max_workers=50) as pool:
        futures = [pool.submit(scan_port, args.target, p, args.timeout)
                   for p in args.ports]
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda row: row["port"])
    opened = [row for row in results if row["state"] == "open"]

    print("\nPORT     STATE           SERVICE")
    print("-" * 44)
    if opened:
        for row in opened:
            print(f"{row['port']:<8} {row['state']:<15} {row['service']}")
    else:
        print("No open ports found in the selected port list.")

    print("-" * 44)
    print(f"Scan complete: {len(args.ports)} checked | {len(opened)} open")

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    prefix = safe_prefix(args.output) if args.output else f"scan_{args.target}_{stamp}"
    json_path = Path(f"{prefix}.json")
    csv_path = Path(f"{prefix}.csv")

    report = {
        "target": args.target,
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "scan_type": "TCP connect",
        "ports_checked": len(args.ports),
        "open_ports": opened,
        "results": results,
        "notice": "For authorized localhost/private-network testing only."
    }
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["port", "state", "service"])
        writer.writeheader()
        writer.writerows(results)

    print(f"JSON report  : {json_path}")
    print(f"CSV report   : {csv_path}")
    print("\nNote: 'closed|filtered' means the TCP connection did not succeed.")
    print("Use only on devices/networks you own or have permission to test.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan cancelled by user.")
        sys.exit(130)
