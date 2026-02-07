"""Report generation for scan results."""

import json
import datetime

from colorama import Fore, Style, init

from vulnchecker.models import Finding

init(autoreset=True)

SEVERITY_COLORS = {
    Finding.SEVERITY_CRITICAL: Fore.RED + Style.BRIGHT,
    Finding.SEVERITY_HIGH: Fore.RED,
    Finding.SEVERITY_MEDIUM: Fore.YELLOW,
    Finding.SEVERITY_LOW: Fore.CYAN,
    Finding.SEVERITY_INFO: Fore.BLUE,
}

SEVERITY_ORDER = [
    Finding.SEVERITY_CRITICAL,
    Finding.SEVERITY_HIGH,
    Finding.SEVERITY_MEDIUM,
    Finding.SEVERITY_LOW,
    Finding.SEVERITY_INFO,
]


def print_banner():
    banner = rf"""
{Fore.GREEN}{Style.BRIGHT}
 __     __    _        ____ _               _
 \ \   / /   | |_ __  / ___| |__   ___  ___| | _____ _ __
  \ \ / / | | | '_ \| |   | '_ \ / _ \/ __| |/ / _ \ '__|
   \ V /| |_| | | | | |___| | | |  __/ (__|   <  __/ |
    \_/  \__,_|_| |_|\____|_| |_|\___|\___|_|\_\___|_|
{Style.RESET_ALL}
    {Fore.WHITE}Website Vulnerability Checker v1.0.0{Style.RESET_ALL}
    {Fore.WHITE}Use responsibly — authorized testing only{Style.RESET_ALL}
"""
    print(banner)


def print_console_report(scan_result):
    """Print a formatted vulnerability report to the console."""
    print(f"\n{'=' * 70}")
    print(f"{Fore.WHITE}{Style.BRIGHT}  SCAN REPORT")
    print(f"{'=' * 70}")
    print(f"  Target : {scan_result.target_url}")
    print(f"  Date   : {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"  Duration: {scan_result.duration_seconds}s")
    print(f"{'=' * 70}\n")

    if scan_result.errors:
        print(f"{Fore.RED}{Style.BRIGHT}  ERRORS:{Style.RESET_ALL}")
        for error in scan_result.errors:
            print(f"    {Fore.RED}! {error}{Style.RESET_ALL}")
        print()

    if not scan_result.findings:
        print(f"  {Fore.GREEN}{Style.BRIGHT}No vulnerabilities found.{Style.RESET_ALL}\n")
        return

    # Group findings by severity
    grouped = {}
    for f in scan_result.findings:
        grouped.setdefault(f.severity, []).append(f)

    # Print summary
    summary = scan_result.summary()
    print(f"  {Style.BRIGHT}SUMMARY:{Style.RESET_ALL}")
    for sev in SEVERITY_ORDER:
        count = summary.get(sev, 0)
        if count > 0:
            color = SEVERITY_COLORS.get(sev, "")
            print(f"    {color}[{sev}]{Style.RESET_ALL}  {count}")
    print(f"    {'─' * 30}")
    print(f"    Total: {len(scan_result.findings)} finding(s)\n")

    # Print details by severity
    print(f"  {Style.BRIGHT}DETAILS:{Style.RESET_ALL}\n")
    idx = 1
    for sev in SEVERITY_ORDER:
        for f in grouped.get(sev, []):
            color = SEVERITY_COLORS.get(f.severity, "")
            print(f"  {color}[{f.severity}]{Style.RESET_ALL} #{idx}: {Style.BRIGHT}{f.title}{Style.RESET_ALL}")
            print(f"    Description : {f.description}")
            if f.remediation:
                print(f"    Remediation : {f.remediation}")
            print()
            idx += 1

    print(f"{'=' * 70}\n")


def generate_json_report(scan_result):
    """Generate a JSON report string."""
    report = {
        "target": scan_result.target_url,
        "scan_date": datetime.datetime.utcnow().isoformat() + "Z",
        "duration_seconds": scan_result.duration_seconds,
        "summary": scan_result.summary(),
        "total_findings": len(scan_result.findings),
        "findings": [f.to_dict() for f in scan_result.findings],
        "errors": scan_result.errors,
    }
    return json.dumps(report, indent=2)


def save_json_report(scan_result, filepath):
    """Save a JSON report to a file."""
    content = generate_json_report(scan_result)
    with open(filepath, "w") as fh:
        fh.write(content)
    return filepath
