#!/usr/bin/env python3
"""
VulnChecker — Website Vulnerability Checking Tool

A modular security scanner that checks websites for common vulnerabilities:
  - Missing/misconfigured security headers
  - SSL/TLS certificate issues
  - Reflected XSS (via harmless canary probes)
  - SQL injection (error-based detection)
  - Sensitive file exposure
  - CORS misconfigurations
  - Cookie security issues
  - Open redirect vulnerabilities

Usage:
    python scan.py <target_url> [options]

IMPORTANT: Only scan websites you own or have explicit authorization to test.
"""

import argparse
import sys

from vulnchecker.scanner import VulnScanner
from vulnchecker.report import print_banner, print_console_report, save_json_report


def parse_args():
    parser = argparse.ArgumentParser(
        description="VulnChecker — Website Vulnerability Checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python scan.py https://example.com\n"
            "  python scan.py example.com --verbose\n"
            "  python scan.py https://example.com -o report.json\n"
            "  python scan.py https://example.com --timeout 15\n"
            "\n"
            "DISCLAIMER: Only scan targets you own or have permission to test.\n"
        ),
    )
    parser.add_argument(
        "target",
        help="Target URL to scan (e.g., https://example.com)",
    )
    parser.add_argument(
        "-o", "--output",
        help="Save JSON report to file",
        metavar="FILE",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--user-agent",
        help="Custom User-Agent string",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show detailed progress output",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print_banner()

    print(f"  [*] Target: {args.target}")
    print(f"  [*] Starting scan...\n")

    scanner = VulnScanner(
        target_url=args.target,
        timeout=args.timeout,
        user_agent=args.user_agent,
        verbose=args.verbose,
    )

    try:
        result = scanner.scan()
    except KeyboardInterrupt:
        print("\n  [!] Scan interrupted by user.")
        sys.exit(1)

    print_console_report(result)

    if args.output:
        save_json_report(result, args.output)
        print(f"  [*] JSON report saved to: {args.output}\n")

    # Exit with non-zero if critical or high findings
    summary = result.summary()
    if summary.get("CRITICAL", 0) > 0 or summary.get("HIGH", 0) > 0:
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
