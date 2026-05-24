#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║         PCAP Automated Analysis Pipeline             ║
║         Powered by tshark + Python                   ║
╚══════════════════════════════════════════════════════╝
Usage:
    python pcap_analyzer.py <file.pcap> [--output report.txt] [--json]
"""

import subprocess
import argparse
import json
import sys
import os
from datetime import datetime
from collections import Counter


# ─── ANSI Colors ───────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    BLUE   = "\033[94m"
    GRAY   = "\033[90m"
    WHITE  = "\033[97m"


# ─── Helpers ───────────────────────────────────────────
def banner():
    print(f"""
{C.CYAN}{C.BOLD}
  ██████╗  ██████╗ █████╗ ██████╗      █████╗ ███╗   ██╗ █████╗ ██╗  ██╗
  ██╔══██╗██╔════╝██╔══██╗██╔══██╗    ██╔══██╗████╗  ██║██╔══██╗██║  ██║
  ██████╔╝██║     ███████║██████╔╝    ███████║██╔██╗ ██║███████║███████║
  ██╔═══╝ ██║     ██╔══██║██╔═══╝     ██╔══██║██║╚██╗██║██╔══██║██╔══██║
  ██║     ╚██████╗██║  ██║██║         ██║  ██║██║ ╚████║██║  ██║██║  ██║
  ╚═╝      ╚═════╝╚═╝  ╚═╝╚═╝         ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝
{C.RESET}{C.GRAY}  Automated PCAP Analysis Pipeline  ·  tshark-powered{C.RESET}
""")


def header(title: str):
    width = 56
    print(f"\n{C.CYAN}{'─' * width}{C.RESET}")
    print(f"{C.BOLD}{C.WHITE}  {title}{C.RESET}")
    print(f"{C.CYAN}{'─' * width}{C.RESET}")


def ok(label: str, value):
    print(f"  {C.GREEN}✔{C.RESET}  {C.WHITE}{label:<28}{C.RESET} {C.YELLOW}{value}{C.RESET}")


def warn(msg: str):
    print(f"  {C.YELLOW}⚠{C.RESET}  {msg}")


def err(msg: str):
    print(f"  {C.RED}✘{C.RESET}  {msg}")


def run_tshark(pcap: str, *args) -> str:
    """Execute tshark with given args and return stdout."""
    cmd = ["tshark", "-r", pcap] + list(args)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60
        )
        return result.stdout.strip()
    except FileNotFoundError:
        err("tshark tidak ditemukan. Install dengan: sudo apt install tshark")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        warn(f"Timeout saat menjalankan: {' '.join(cmd)}")
        return ""


def parse_lines(output: str) -> list:
    """Split tshark output into non-empty lines."""
    return [ln.strip() for ln in output.splitlines() if ln.strip()]


# ─── Analysis Modules ──────────────────────────────────

def get_basic_info(pcap: str) -> dict:
    """Total packets, file size, capture duration."""
    size_bytes = os.path.getsize(pcap)
    size_kb    = size_bytes / 1024

    # Total packet count
    out = run_tshark(pcap, "-T", "fields", "-e", "frame.number",
                     "-E", "separator=,")
    lines = parse_lines(out)
    total_packets = len(lines)

    # Duration: timestamp of first & last packet
    ts_out = run_tshark(pcap, "-T", "fields", "-e", "frame.time_epoch",
                        "-E", "separator=,")
    ts_lines = [l for l in parse_lines(ts_out) if l]
    duration = 0.0
    start_ts = end_ts = None
    if ts_lines:
        try:
            start_ts = float(ts_lines[0])
            end_ts   = float(ts_lines[-1])
            duration = end_ts - start_ts
        except ValueError:
            pass

    return {
        "file"          : os.path.basename(pcap),
        "size_kb"       : round(size_kb, 2),
        "total_packets" : total_packets,
        "duration_sec"  : round(duration, 3),
        "start_epoch"   : start_ts,
        "end_epoch"     : end_ts,
    }


def get_protocols(pcap: str) -> dict:
    """Protocol distribution across all frames."""
    out = run_tshark(pcap, "-T", "fields", "-e", "frame.protocols",
                     "-E", "separator=,")
    proto_counter: Counter = Counter()
    for line in parse_lines(out):
        for proto in line.split(":"):
            if proto:
                proto_counter[proto.upper()] += 1
    return dict(proto_counter.most_common(15))


def get_top_ips(pcap: str, top_n: int = 10) -> dict:
    """Top source IPs by packet count."""
    out = run_tshark(pcap, "-T", "fields", "-e", "ip.src",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line] += 1
    return dict(counter.most_common(top_n))


def get_top_dst_ips(pcap: str, top_n: int = 10) -> dict:
    """Top destination IPs by packet count."""
    out = run_tshark(pcap, "-T", "fields", "-e", "ip.dst",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line] += 1
    return dict(counter.most_common(top_n))


def get_http_methods(pcap: str) -> dict:
    """HTTP method breakdown (GET, POST, etc.)."""
    out = run_tshark(pcap, "-Y", "http.request",
                     "-T", "fields", "-e", "http.request.method",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line.upper()] += 1
    return dict(counter.most_common())


def get_http_hosts(pcap: str, top_n: int = 10) -> dict:
    """Top HTTP Host headers."""
    out = run_tshark(pcap, "-Y", "http.request",
                     "-T", "fields", "-e", "http.host",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line] += 1
    return dict(counter.most_common(top_n))


def get_http_status_codes(pcap: str) -> dict:
    """HTTP response status code distribution."""
    out = run_tshark(pcap, "-Y", "http.response",
                     "-T", "fields", "-e", "http.response.code",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line] += 1
    return dict(counter.most_common())


def get_dns_queries(pcap: str, top_n: int = 10) -> dict:
    """Top queried DNS names."""
    out = run_tshark(pcap, "-Y", "dns.qry.name",
                     "-T", "fields", "-e", "dns.qry.name",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line] += 1
    return dict(counter.most_common(top_n))


def get_top_ports(pcap: str, top_n: int = 10) -> dict:
    """Top destination TCP/UDP ports."""
    out = run_tshark(pcap, "-T", "fields",
                     "-e", "tcp.dstport", "-e", "udp.dstport",
                     "-E", "separator=|")
    counter: Counter = Counter()
    for line in parse_lines(out):
        parts = line.split("|")
        for p in parts:
            p = p.strip()
            if p:
                counter[p] += 1
    return dict(counter.most_common(top_n))


def get_tls_sni(pcap: str, top_n: int = 10) -> dict:
    """TLS Server Name Indication (SNI) — reveals HTTPS destinations."""
    out = run_tshark(pcap,
                     "-Y", "tls.handshake.extensions_server_name",
                     "-T", "fields",
                     "-e", "tls.handshake.extensions_server_name",
                     "-E", "separator=,")
    counter: Counter = Counter()
    for line in parse_lines(out):
        if line:
            counter[line] += 1
    return dict(counter.most_common(top_n))


def get_conversations(pcap: str, top_n: int = 10) -> list:
    """Top TCP conversations by bytes transferred."""
    out = run_tshark(pcap, "-q", "-z", "conv,tcp")
    lines = parse_lines(out)
    convs = []
    for ln in lines:
        # Lines look like: "A.B.C.D:p <-> W.X.Y.Z:q   N   N   N   N   N   N"
        if "<->" in ln and not ln.startswith("="):
            parts = ln.split()
            if len(parts) >= 9:
                convs.append({
                    "src"    : parts[0],
                    "dst"    : parts[2],
                    "frames" : parts[3],
                    "bytes"  : parts[4],
                })
    return convs[:top_n]


def detect_anomalies(info: dict, protocols: dict,
                     http_methods: dict) -> list:
    """Simple heuristic anomaly flags."""
    flags = []

    post_count = http_methods.get("POST", 0)
    if post_count > 100:
        flags.append(f"High POST volume: {post_count} requests (possible data exfiltration / brute-force)")

    total = info["total_packets"]
    if total > 10_000:
        flags.append(f"Large capture: {total:,} packets — consider filtering")

    if info["duration_sec"] > 0:
        pps = total / info["duration_sec"]
        if pps > 5000:
            flags.append(f"High packet rate: {pps:,.0f} pkt/s (possible flood/scan)")

    if "ICMP" in protocols and protocols["ICMP"] > 500:
        flags.append(f"High ICMP count: {protocols['ICMP']} — possible ping sweep/scan")

    return flags


# ─── Report Builder ────────────────────────────────────

def build_report(pcap: str) -> dict:
    """Run all analysis modules and return a unified report dict."""
    print(f"\n{C.GRAY}  Analyzing: {pcap}{C.RESET}")

    steps = [
        ("Basic info",          lambda: get_basic_info(pcap)),
        ("Protocol stats",      lambda: get_protocols(pcap)),
        ("Top source IPs",      lambda: get_top_ips(pcap)),
        ("Top dest IPs",        lambda: get_top_dst_ips(pcap)),
        ("HTTP methods",        lambda: get_http_methods(pcap)),
        ("HTTP hosts",          lambda: get_http_hosts(pcap)),
        ("HTTP status codes",   lambda: get_http_status_codes(pcap)),
        ("DNS queries",         lambda: get_dns_queries(pcap)),
        ("Top ports",           lambda: get_top_ports(pcap)),
        ("TLS SNI",             lambda: get_tls_sni(pcap)),
        ("Conversations",       lambda: get_conversations(pcap)),
    ]

    results = {}
    for label, fn in steps:
        print(f"  {C.GRAY}→ {label}...{C.RESET}", end="\r")
        try:
            results[label] = fn()
        except Exception as ex:
            results[label] = {}
            warn(f"{label}: {ex}")
    print(f"  {C.GREEN}✔ Analysis complete.{' ' * 20}{C.RESET}")

    info = results["Basic info"]
    anomalies = detect_anomalies(
        info,
        results["Protocol stats"],
        results["HTTP methods"],
    )

    return {
        "generated_at" : datetime.now().isoformat(timespec="seconds"),
        "pcap_file"    : pcap,
        **results,
        "anomaly_flags": anomalies,
    }


# ─── Console Display ───────────────────────────────────

def display_report(r: dict):
    banner()
    ts = r["generated_at"]
    print(f"  {C.GRAY}Generated : {ts}  |  File: {r['pcap_file']}{C.RESET}")

    # 1. Basic Info
    header("① BASIC INFO")
    info = r["Basic info"]
    ok("File",           info["file"])
    ok("File size",      f"{info['size_kb']} KB")
    ok("Total packets",  f"{info['total_packets']:,}")
    ok("Capture duration", f"{info['duration_sec']} s")

    # 2. Protocols
    header("② PROTOCOL DISTRIBUTION  (top 15)")
    for proto, count in r["Protocol stats"].items():
        max_val = max(r["Protocol stats"].values()) if r["Protocol stats"] else 1
        bar = "█" * min(count // max(max_val // 20 + 1, 1), 30)
        print(f"  {C.CYAN}{proto:<12}{C.RESET} {C.YELLOW}{count:>8,}{C.RESET}  {C.BLUE}{bar}{C.RESET}")

    # 3. Top Source IPs
    header("③ TOP SOURCE IPs")
    for ip, cnt in r["Top source IPs"].items():
        ok(ip, f"{cnt:,} pkts")

    # 4. Top Dest IPs
    header("④ TOP DESTINATION IPs")
    for ip, cnt in r["Top dest IPs"].items():
        ok(ip, f"{cnt:,} pkts")

    # 5. HTTP Methods
    header("⑤ HTTP METHODS")
    methods = r["HTTP methods"]
    if methods:
        for method, cnt in methods.items():
            color = C.RED if method == "POST" else C.GREEN
            print(f"  {color}{method:<10}{C.RESET} {C.YELLOW}{cnt:,}{C.RESET}")
    else:
        warn("No HTTP traffic detected")

    # 6. HTTP Hosts
    header("⑥ HTTP HOST HEADERS  (top 10)")
    hosts = r["HTTP hosts"]
    if hosts:
        for host, cnt in hosts.items():
            ok(host, f"{cnt:,} reqs")
    else:
        warn("No HTTP host headers found")

    # 7. HTTP Status Codes
    header("⑦ HTTP RESPONSE STATUS CODES")
    codes = r["HTTP status codes"]
    if codes:
        for code, cnt in codes.items():
            color = C.RED if code.startswith("4") or code.startswith("5") else C.GREEN
            print(f"  {color}{code:<10}{C.RESET} {C.YELLOW}{cnt:,}{C.RESET}")
    else:
        warn("No HTTP responses found")

    # 8. DNS Queries
    header("⑧ TOP DNS QUERIES")
    dns = r["DNS queries"]
    if dns:
        for name, cnt in dns.items():
            ok(name[:42], f"{cnt:,} queries")
    else:
        warn("No DNS traffic found")

    # 9. Top Ports
    header("⑨ TOP DESTINATION PORTS")
    ports = r["Top ports"]
    for port, cnt in ports.items():
        ok(f":{port}", f"{cnt:,} pkts")

    # 10. TLS SNI
    header("⑩ TLS SNI (HTTPS Destinations)")
    sni = r["TLS SNI"]
    if sni:
        for name, cnt in sni.items():
            ok(name[:42], f"{cnt:,}")
    else:
        warn("No TLS SNI records found")

    # 11. Conversations
    header("⑪ TOP TCP CONVERSATIONS")
    convs = r["Conversations"]
    if convs:
        print(f"  {C.GRAY}{'SRC':<28} {'DST':<28} {'FRAMES':>8}  {'BYTES':>10}{C.RESET}")
        for c in convs:
            print(f"  {C.CYAN}{c['src']:<28}{C.RESET} "
                  f"{C.WHITE}{c['dst']:<28}{C.RESET} "
                  f"{C.YELLOW}{c['frames']:>8}{C.RESET}  "
                  f"{C.GREEN}{c['bytes']:>10}{C.RESET}")
    else:
        warn("No conversation data found")

    # 12. Anomaly Flags
    header("⑫ ANOMALY FLAGS")
    flags = r["anomaly_flags"]
    if flags:
        for flag in flags:
            print(f"  {C.RED}⚑{C.RESET}  {C.YELLOW}{flag}{C.RESET}")
    else:
        print(f"  {C.GREEN}✔{C.RESET}  No anomalies detected")

    print(f"\n{C.CYAN}{'═' * 56}{C.RESET}\n")


# ─── Save Outputs ──────────────────────────────────────

def save_text_report(r: dict, path: str):
    """Write a plain-text version of the report."""
    lines = []
    lines.append("=" * 60)
    lines.append("  PCAP ANALYSIS REPORT")
    lines.append(f"  Generated : {r['generated_at']}")
    lines.append(f"  File      : {r['pcap_file']}")
    lines.append("=" * 60)

    info = r["Basic info"]
    lines += [
        "\n[BASIC INFO]",
        f"  File          : {info['file']}",
        f"  Size          : {info['size_kb']} KB",
        f"  Total Packets : {info['total_packets']:,}",
        f"  Duration      : {info['duration_sec']} s",
    ]

    lines.append("\n[PROTOCOL DISTRIBUTION]")
    for k, v in r["Protocol stats"].items():
        lines.append(f"  {k:<14} : {v:,}")

    lines.append("\n[HTTP METHODS]")
    for k, v in r["HTTP methods"].items():
        lines.append(f"  {k:<10} : {v:,}")

    lines.append("\n[TOP SOURCE IPs]")
    for k, v in r["Top source IPs"].items():
        lines.append(f"  {k:<20} : {v:,} pkts")

    lines.append("\n[TOP DESTINATION IPs]")
    for k, v in r["Top dest IPs"].items():
        lines.append(f"  {k:<20} : {v:,} pkts")

    lines.append("\n[DNS QUERIES]")
    for k, v in r["DNS queries"].items():
        lines.append(f"  {k:<40} : {v:,}")

    lines.append("\n[TLS SNI]")
    for k, v in r["TLS SNI"].items():
        lines.append(f"  {k:<40} : {v:,}")

    lines.append("\n[TOP PORTS]")
    for k, v in r["Top ports"].items():
        lines.append(f"  :{k:<8} : {v:,} pkts")

    lines.append("\n[ANOMALY FLAGS]")
    flags = r["anomaly_flags"]
    if flags:
        for f in flags:
            lines.append(f"  ⚑  {f}")
    else:
        lines.append("  No anomalies detected")

    lines.append("\n" + "=" * 60)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"  {C.GREEN}✔{C.RESET}  Text report saved → {C.CYAN}{path}{C.RESET}")


def save_json_report(r: dict, path: str):
    """Write full report as JSON."""
    # Remove non-serializable epoch floats from display
    export = {k: v for k, v in r.items()
              if k not in ("start_epoch", "end_epoch")}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(export, fh, indent=2, ensure_ascii=False)
    print(f"  {C.GREEN}✔{C.RESET}  JSON report saved → {C.CYAN}{path}{C.RESET}")


# ─── Entry Point ───────────────────────────────────────

def check_tshark():
    """Verify tshark is installed."""
    try:
        result = subprocess.run(["tshark", "--version"],
                                capture_output=True, text=True, timeout=5)
        version_line = result.stdout.splitlines()[0] if result.stdout else "?"
        print(f"  {C.GRAY}tshark: {version_line}{C.RESET}")
        return True
    except FileNotFoundError:
        err("tshark tidak ditemukan!")
        print(f"\n  Install:\n"
              f"    Ubuntu/Debian : {C.CYAN}sudo apt install tshark{C.RESET}\n"
              f"    Windows       : {C.CYAN}https://www.wireshark.org/download.html{C.RESET}\n"
              f"    macOS         : {C.CYAN}brew install wireshark{C.RESET}\n")
        return False


def main():
    parser = argparse.ArgumentParser(
        description="Automated PCAP Analysis Pipeline using tshark",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python pcap_analyzer.py capture.pcap
  python pcap_analyzer.py capture.pcap --output report.txt
  python pcap_analyzer.py capture.pcap --output report.txt --json
        """
    )
    parser.add_argument("pcap",   help="Path to the .pcap / .pcapng file")
    parser.add_argument("--output", "-o", default=None,
                        help="Save plain-text report to this file")
    parser.add_argument("--json", "-j", action="store_true",
                        help="Also save a JSON report (<output>.json)")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress console display (only save files)")

    args = parser.parse_args()

    # Validate input
    if not os.path.isfile(args.pcap):
        err(f"File tidak ditemukan: {args.pcap}")
        sys.exit(1)

    if not check_tshark():
        sys.exit(1)

    # Run analysis
    report = build_report(args.pcap)

    # Display
    if not args.quiet:
        display_report(report)

    # Save text report
    if args.output:
        save_text_report(report, args.output)

    # Save JSON report
    if args.json:
        json_path = (args.output + ".json") if args.output else (args.pcap + "_report.json")
        save_json_report(report, json_path)

    if not args.output and not args.json:
        # Auto-save alongside pcap
        default_out = os.path.splitext(args.pcap)[0] + "_report.txt"
        save_text_report(report, default_out)


if __name__ == "__main__":
    main()