"""
scanner/network_scan.py - Async multi-target and CIDR range scanning
Supports:
  - Single IP / hostname
  - CIDR notation (e.g. 192.168.1.0/24)
  - File with list of targets (one per line)

Usage:
  python main.py -t 192.168.1.0/24 --mode network
  python main.py -t targets.txt --mode network
"""

import asyncio
import ipaddress
import socket
import os
from concurrent.futures import ThreadPoolExecutor
from scanner.nmap_scan import NmapScanner
from scanner.vuln_check import VulnChecker
from scanner.fingerprint import ServiceFingerprinter


class NetworkScanner:
    def __init__(self, target_input, ports, timeout, threads, logger):
        self.target_input = target_input
        self.ports = ports
        self.timeout = timeout
        self.threads = threads
        self.logger = logger
        self.all_results = []

    def _expand_targets(self):
        """Return list of target strings from CIDR, file, or single target."""
        targets = []
        t = self.target_input.strip()

        # File of targets
        if os.path.isfile(t):
            with open(t) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
            self.logger.info(f"  Loaded {len(targets)} targets from {t}")
            return targets

        # CIDR block
        try:
            network = ipaddress.ip_network(t, strict=False)
            targets = [str(ip) for ip in network.hosts()]
            self.logger.info(f"  Expanded {t} to {len(targets)} hosts")
            return targets
        except ValueError:
            pass

        # Single target
        targets.append(t)
        return targets

    def _is_alive(self, host):
        """Quick TCP probe to check if host is reachable on common ports."""
        for port in [80, 443, 22, 21, 23, 8080]:
            try:
                sock = socket.create_connection((host, port), timeout=1)
                sock.close()
                return True
            except Exception:
                pass
        return False

    def _scan_one(self, target):
        """Full scan on a single target. Runs in a thread."""
        self.logger.info(f"\n  Scanning: {target}")

        # Quick alive check (skip obviously dead hosts)
        if not self._is_alive(target):
            self.logger.info(f"  {target} - no common ports reachable, skipping.")
            return None

        result = {"target": target, "nmap": {}, "fingerprint": [], "vulnerabilities": []}

        # Nmap
        try:
            nmap = NmapScanner(target, self.ports, self.logger)
            result["nmap"] = nmap.scan()
        except Exception as e:
            self.logger.error(f"  Nmap failed on {target}: {e}")

        # Fingerprint
        try:
            open_ports = result["nmap"].get("open_ports", [])
            if open_ports:
                fp = ServiceFingerprinter(target, open_ports, self.timeout, self.logger)
                result["fingerprint"] = fp.run()
        except Exception as e:
            self.logger.error(f"  Fingerprint failed on {target}: {e}")

        # Vuln checks (only if HTTP/HTTPS detected)
        try:
            open_ports = result["nmap"].get("open_ports", [])
            has_web = any(
                p.get("service", "") in ["http", "https"] or
                int(p.get("port", 0)) in [80, 443, 8080, 8443]
                for p in open_ports
            )
            if has_web:
                scheme = "https" if any(int(p.get("port", 0)) == 443 for p in open_ports) else "http"
                vuln = VulnChecker(f"{scheme}://{target}", self.timeout, self.logger)
                result["vulnerabilities"] = vuln.run()
        except Exception as e:
            self.logger.error(f"  Vuln check failed on {target}: {e}")

        return result

    def run(self):
        targets = self._expand_targets()
        self.logger.info(f"  Starting network scan: {len(targets)} targets, {self.threads} threads")

        results = []
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._scan_one, t): t for t in targets}
            for future in futures:
                r = future.result()
                if r:
                    results.append(r)
                    self.logger.info(
                        f"  Done: {r['target']} — "
                        f"{len(r['nmap'].get('open_ports', []))} ports, "
                        f"{len(r['vulnerabilities'])} vulns"
                    )

        self.logger.info(f"\n  Network scan complete. {len(results)}/{len(targets)} hosts active.")
        return results
