"""
scanner/msf_integration.py - Metasploit Framework RPC integration
Connects to a running msfrpcd daemon and:
  1. Searches for modules matching discovered services/CVEs
  2. Optionally auto-runs safe auxiliary modules (scanners only, NOT exploits)
  3. Returns module suggestions mapped to discovered ports

SETUP (on your Metasploitable / Kali VM):
  # Start the Metasploit RPC daemon:
  msfrpcd -P yourpassword -S -a 127.0.0.1

  # Install the Python client:
  pip install pymetasploit3

USAGE:
  python main.py -t 192.168.1.100 --msf --msf-pass yourpassword

NOTE: This module ONLY auto-runs auxiliary/scanner modules, NEVER exploit modules.
Exploitation requires explicit --msf-exploit flag and is the user's responsibility.
"""

import time

try:
    from pymetasploit3.msfrpc import MsfRpcClient
    MSF_AVAILABLE = True
except ImportError:
    MSF_AVAILABLE = False


class MetasploitIntegration:
    def __init__(self, host, password, msf_host="127.0.0.1", msf_port=55553, logger=None):
        self.host = host
        self.password = password
        self.msf_host = msf_host
        self.msf_port = msf_port
        self.logger = logger
        self.client = None
        self.findings = []

    def connect(self):
        if not MSF_AVAILABLE:
            self.logger.error(
                "  pymetasploit3 not installed. Run: pip install pymetasploit3"
            )
            return False
        try:
            self.client = MsfRpcClient(
                self.password, server=self.msf_host,
                port=self.msf_port, ssl=False
            )
            self.logger.info(f"  Connected to Metasploit RPC at {self.msf_host}:{self.msf_port}")
            return True
        except Exception as e:
            self.logger.error(f"  Could not connect to msfrpcd: {e}")
            self.logger.error("  Make sure msfrpcd is running: msfrpcd -P <pass> -S -a 127.0.0.1")
            return False

    def search_modules(self, keyword):
        """Search MSF for modules matching a keyword."""
        try:
            results = self.client.modules.search(keyword)
            return results
        except Exception as e:
            self.logger.debug(f"  MSF search error for '{keyword}': {e}")
            return []

    def suggest_modules(self, open_ports, cve_findings=None):
        """
        Map discovered services to relevant Metasploit modules.
        Returns suggestions only — does NOT execute exploits.
        """
        if not self.client:
            return []

        suggestions = []
        checked = set()

        # Search by service name
        for port in open_ports:
            svc = port.get("service", "").lower()
            product = port.get("product", "").lower()
            port_num = port.get("port", "")

            for keyword in [svc, product]:
                if not keyword or keyword in checked or keyword == "unknown":
                    continue
                checked.add(keyword)

                modules = self.search_modules(keyword)
                for mod in modules[:5]:  # limit per service
                    mod_type = mod.get("type", "")
                    mod_name = mod.get("fullname", mod.get("name", ""))
                    rank = mod.get("rank", "")
                    suggestions.append({
                        "service": svc,
                        "port": port_num,
                        "module": mod_name,
                        "type": mod_type,
                        "rank": rank,
                        "safe_to_run": mod_type == "auxiliary",
                    })

        # Search by CVE ID
        if cve_findings:
            for cve in cve_findings[:10]:
                cve_id = cve.get("cve_id", "")
                if cve_id and cve_id not in checked:
                    checked.add(cve_id)
                    modules = self.search_modules(cve_id)
                    for mod in modules[:3]:
                        mod_name = mod.get("fullname", mod.get("name", ""))
                        suggestions.append({
                            "cve": cve_id,
                            "module": mod_name,
                            "type": mod.get("type", ""),
                            "rank": mod.get("rank", ""),
                            "safe_to_run": mod.get("type", "") == "auxiliary",
                        })

        self.logger.info(f"  Found {len(suggestions)} Metasploit module suggestions.")
        return suggestions

    def run_auxiliary(self, module_name, options: dict):
        """
        Run a SINGLE auxiliary module with given options.
        Returns the console output.
        NEVER runs exploit or post modules.
        """
        if not self.client:
            return "Not connected to MSF RPC."

        if not module_name.startswith("auxiliary/"):
            return f"Refused: '{module_name}' is not an auxiliary module. Only auxiliary modules are auto-run."

        self.logger.info(f"  Running auxiliary module: {module_name}")
        try:
            console = self.client.consoles.console()
            console.write(f"use {module_name}\n")
            time.sleep(0.5)
            for key, val in options.items():
                console.write(f"set {key} {val}\n")
                time.sleep(0.2)
            console.write("run\n")

            # Wait for completion
            output = ""
            for _ in range(30):
                time.sleep(1)
                data = console.read()
                output += data.get("data", "")
                if not data.get("busy", True):
                    break

            console.destroy()
            return output
        except Exception as e:
            return f"Error running module: {e}"

    def auto_scan_auxiliaries(self, open_ports, target_host):
        """
        Automatically run safe auxiliary scanner modules against discovered ports.
        Examples: smb_version, ftp_anonymous, ssh_version, vnc_none_auth, etc.
        """
        if not self.client:
            return {}

        auto_modules = {
            21: ("auxiliary/scanner/ftp/ftp_version", {}),
            22: ("auxiliary/scanner/ssh/ssh_version", {}),
            23: ("auxiliary/scanner/telnet/telnet_version", {}),
            25: ("auxiliary/scanner/smtp/smtp_version", {}),
            80: ("auxiliary/scanner/http/http_version", {}),
            443: ("auxiliary/scanner/http/http_version", {}),
            445: ("auxiliary/scanner/smb/smb_version", {}),
            3306: ("auxiliary/scanner/mysql/mysql_version", {}),
            5432: ("auxiliary/scanner/postgres/postgres_version", {}),
            3389: ("auxiliary/scanner/rdp/rdp_scanner", {}),
            161: ("auxiliary/scanner/snmp/snmp_login", {}),
        }

        results = {}
        port_nums = [int(p.get("port", 0)) for p in open_ports]

        for port_num, (mod, extra_opts) in auto_modules.items():
            if port_num not in port_nums:
                continue
            self.logger.info(f"  Auto-running {mod} on port {port_num}...")
            opts = {"RHOSTS": target_host, "RPORT": port_num}
            opts.update(extra_opts)
            output = self.run_auxiliary(mod, opts)
            results[f"{mod}:{port_num}"] = output[:500]  # truncate

        return results

    def run(self, open_ports, cve_findings=None, auto_run=False, target_host=None):
        if not self.connect():
            return {"suggestions": [], "auto_results": {}}

        suggestions = self.suggest_modules(open_ports, cve_findings)
        auto_results = {}

        if auto_run and target_host:
            self.logger.info("  Running auto auxiliary scan...")
            auto_results = self.auto_scan_auxiliaries(open_ports, target_host)

        return {
            "suggestions": suggestions,
            "auto_results": auto_results
        }
