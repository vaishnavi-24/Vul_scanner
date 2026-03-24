#!/usr/bin/env python3
"""
Automated Web Vulnerability Scanner - Advanced Edition v2
Usage: python main.py -t <target> [options]
"""

import argparse
import sys
from scanner.core import Scanner
from scanner.utils.helpers import setup_logging, banner


def parse_args():
    parser = argparse.ArgumentParser(
        description="Automated Web Vulnerability Scanner v2",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-t", "--target", required=True,
        help="Target: IP, URL, CIDR (192.168.1.0/24), or file of targets")
    parser.add_argument("--ports", default="1-1000",
        help="Port range for Nmap (default: 1-1000)")
    parser.add_argument("--wordlist", default="wordlists/common.txt",
        help="Wordlist for directory brute force")
    parser.add_argument("--threads", type=int, default=10,
        help="Threads (default: 10)")
    parser.add_argument("--timeout", type=int, default=5,
        help="Timeout in seconds (default: 5)")
    parser.add_argument("--output", default="report",
        help="Output file name (default: report)")
    parser.add_argument("--skip-nmap", action="store_true")
    parser.add_argument("--skip-dirbrute", action="store_true")
    parser.add_argument("--skip-vuln", action="store_true")
    parser.add_argument("--fingerprint", action="store_true",
        help="Enable service fingerprinting (banner grabbing)")
    parser.add_argument("--cve", action="store_true",
        help="Enable CVE lookup via NVD API")
    parser.add_argument("--nvd-key", default=None,
        help="NVD API key for higher rate limits")
    parser.add_argument("--network", action="store_true",
        help="Network/CIDR mode - scan multiple hosts")
    parser.add_argument("--msf", action="store_true",
        help="Enable Metasploit RPC integration")
    parser.add_argument("--msf-host", default="127.0.0.1")
    parser.add_argument("--msf-port", type=int, default=55553)
    parser.add_argument("--msf-pass", default="msfrpc")
    parser.add_argument("--msf-auto", action="store_true",
        help="Auto-run safe auxiliary modules via MSF")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args()


def main():
    banner()
    args = parse_args()
    logger = setup_logging(args.verbose)

    print("\n[!] IMPORTANT: Only scan systems you own or have explicit written permission to test.")
    print("[!] Unauthorized scanning is illegal. Use only on lab environments.\n")

    scanner = Scanner(
        target=args.target, ports=args.ports, wordlist=args.wordlist,
        threads=args.threads, timeout=args.timeout, output=args.output,
        verbose=args.verbose, logger=logger,
        enable_fingerprint=args.fingerprint, enable_cve=args.cve,
        nvd_key=args.nvd_key, network_mode=args.network,
        enable_msf=args.msf, msf_host=args.msf_host,
        msf_port=args.msf_port, msf_pass=args.msf_pass, msf_auto=args.msf_auto,
    )

    try:
        scanner.run(
            run_nmap=not args.skip_nmap,
            run_dirbrute=not args.skip_dirbrute,
            run_vuln=not args.skip_vuln,
        )
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted.")
        sys.exit(0)


if __name__ == "__main__":
    main()
