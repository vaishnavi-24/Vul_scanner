"""
scanner/core.py - Advanced orchestrator v2
"""

import time
from scanner.nmap_scan import NmapScanner
from scanner.dir_brute import DirBrute
from scanner.vuln_check import VulnChecker
from scanner.report import ReportGenerator


class Scanner:
    def __init__(self, target, ports, wordlist, threads, timeout, output,
                 verbose, logger,
                 enable_fingerprint=False, enable_cve=False, nvd_key=None,
                 network_mode=False, enable_msf=False, msf_host="127.0.0.1",
                 msf_port=55553, msf_pass="msfrpc", msf_auto=False):
        self.target = target
        self.ports = ports
        self.wordlist = wordlist
        self.threads = threads
        self.timeout = timeout
        self.output = output
        self.verbose = verbose
        self.logger = logger
        self.enable_fingerprint = enable_fingerprint
        self.enable_cve = enable_cve
        self.nvd_key = nvd_key
        self.network_mode = network_mode
        self.enable_msf = enable_msf
        self.msf_host = msf_host
        self.msf_port = msf_port
        self.msf_pass = msf_pass
        self.msf_auto = msf_auto

        self.results = {
            "target": target,
            "scan_time": None,
            "nmap": {},
            "directories": [],
            "vulnerabilities": [],
            "fingerprint": [],
            "cve_findings": [],
            "msf": {},
            "network_hosts": [],
        }

    def _section(self, title):
        self.logger.info("=" * 55)
        self.logger.info(f"  {title}")
        self.logger.info("=" * 55)

    def run(self, run_nmap=True, run_dirbrute=True, run_vuln=True):
        start = time.time()

        # ---- Network / CIDR mode ----
        if self.network_mode:
            self._section("Network / CIDR Scan Mode")
            from scanner.network_scan import NetworkScanner
            ns = NetworkScanner(self.target, self.ports, self.timeout, self.threads, self.logger)
            self.results["network_hosts"] = ns.run()
            self.results["scan_time"] = round(time.time() - start, 2)
            self._generate_report()
            return

        self.logger.info(f"Target: {self.target}")

        # ---- Nmap ----
        if run_nmap:
            self._section("MODULE 1 · Nmap Port & Service Scan")
            nmap = NmapScanner(self.target, self.ports, self.logger)
            self.results["nmap"] = nmap.scan()

        # ---- Service Fingerprinting ----
        if self.enable_fingerprint:
            self._section("MODULE 2 · Service Fingerprinting")
            from scanner.fingerprint import ServiceFingerprinter
            host = self.results["nmap"].get("host", self.target)
            open_ports = self.results["nmap"].get("open_ports", [])
            fp = ServiceFingerprinter(host, open_ports, self.timeout, self.logger)
            self.results["fingerprint"] = fp.run()

        # ---- Directory Brute Force ----
        if run_dirbrute:
            self._section("MODULE 3 · Directory Brute Force")
            dirbrute = DirBrute(self.target, self.wordlist, self.threads, self.timeout, self.logger)
            self.results["directories"] = dirbrute.run()

        # ---- Vulnerability Checks ----
        if run_vuln:
            self._section("MODULE 4 · Web Vulnerability Checks")
            vuln = VulnChecker(self.target, self.timeout, self.logger)
            self.results["vulnerabilities"] = vuln.run()

        # ---- CVE Lookup ----
        if self.enable_cve:
            self._section("MODULE 5 · CVE Lookup (NVD)")
            from scanner.cve_lookup import CVELookup
            cve = CVELookup(self.results["nmap"], self.logger, api_key=self.nvd_key)
            self.results["cve_findings"] = cve.run()

        # ---- Metasploit Integration ----
        if self.enable_msf:
            self._section("MODULE 6 · Metasploit RPC")
            from scanner.msf_integration import MetasploitIntegration
            msf = MetasploitIntegration(
                host=self.target, password=self.msf_pass,
                msf_host=self.msf_host, msf_port=self.msf_port,
                logger=self.logger
            )
            self.results["msf"] = msf.run(
                open_ports=self.results["nmap"].get("open_ports", []),
                cve_findings=self.results["cve_findings"],
                auto_run=self.msf_auto,
                target_host=self.results["nmap"].get("host", self.target),
            )

        # ---- Report ----
        self.results["scan_time"] = round(time.time() - start, 2)
        self._generate_report()

    def _generate_report(self):
        self._section("Generating Report")
        report = ReportGenerator(self.results, self.output, self.logger)
        report.generate()
        self.logger.info(f"\n  Scan complete in {self.results['scan_time']}s")
        self.logger.info(f"  Reports: {self.output}.json  |  {self.output}.html")
