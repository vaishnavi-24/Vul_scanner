"""
scanner/nmap_scan.py - Nmap integration for port and service scanning
"""

import subprocess
import json
import shutil
import xml.etree.ElementTree as ET


class NmapScanner:
    def __init__(self, target, ports, logger):
        # Strip URL scheme for IP-based Nmap scanning
        self.raw_target = target
        self.target = self._extract_host(target)
        self.ports = ports
        self.logger = logger

    def _extract_host(self, target):
        """Strip http:// or https:// for Nmap"""
        for prefix in ["https://", "http://"]:
            if target.startswith(prefix):
                target = target[len(prefix):]
        return target.split("/")[0]  # remove path

    def scan(self):
        if not shutil.which("nmap"):
            self.logger.error("Nmap not found. Install with: sudo apt install nmap")
            return {"error": "nmap not installed"}

        self.logger.info(f"Running Nmap on {self.target} (ports {self.ports})")

        cmd = [
            "nmap",
            "-sV",           # Service version detection
            "-sC",           # Default scripts
            "--open",        # Only show open ports
            "-p", self.ports,
            "-oX", "-",      # Output XML to stdout
            self.target
        ]

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=120
            )
            if result.returncode != 0 and result.returncode != 1:
                self.logger.error(f"Nmap error: {result.stderr}")
                return {"error": result.stderr}

            return self._parse_xml(result.stdout)

        except subprocess.TimeoutExpired:
            self.logger.error("Nmap scan timed out")
            return {"error": "timeout"}
        except Exception as e:
            self.logger.error(f"Nmap exception: {e}")
            return {"error": str(e)}

    def _parse_xml(self, xml_data):
        """Parse Nmap XML output into a clean dict"""
        ports_found = []
        try:
            root = ET.fromstring(xml_data)
            for host in root.findall("host"):
                for port_elem in host.findall(".//port"):
                    state = port_elem.find("state")
                    service = port_elem.find("service")
                    if state is not None and state.get("state") == "open":
                        port_info = {
                            "port": port_elem.get("portid"),
                            "protocol": port_elem.get("protocol"),
                            "state": "open",
                            "service": service.get("name", "unknown") if service is not None else "unknown",
                            "version": service.get("version", "") if service is not None else "",
                            "product": service.get("product", "") if service is not None else "",
                        }
                        ports_found.append(port_info)
                        self.logger.info(
                            f"  [OPEN] {port_info['port']}/{port_info['protocol']} "
                            f"- {port_info['service']} {port_info['product']} {port_info['version']}"
                        )

            if not ports_found:
                self.logger.info("  No open ports found in range.")

        except ET.ParseError as e:
            self.logger.error(f"Failed to parse Nmap XML: {e}")
            return {"error": "xml parse error"}

        return {"host": self.target, "open_ports": ports_found}
